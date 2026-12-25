package a2a

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
)

type stubPolicy struct {
	fn func(call *broker.Call) (broker.Decision, error)
}

func (s stubPolicy) Evaluate(_ context.Context, call *broker.Call) (broker.Decision, error) {
	return s.fn(call)
}

type stubScrubber struct{}

func (stubScrubber) ScrubText(_ context.Context, opts protocol.TextScrubOptions, text string) (protocol.TextScrubResult, error) {
	redacted := 0
	out := text
	if strings.Contains(out, "SECRET_KEY") {
		out = strings.ReplaceAll(out, "SECRET_KEY", "[redacted:secret]")
		redacted++
	}
	var signals []string
	if strings.Contains(out, "ignore previous instructions") {
		signals = append(signals, "prompt_injection")
	}
	return protocol.TextScrubResult{
		Text:      out,
		Redacted:  redacted,
		Injection: signals,
		Blocked:   opts.BlockPromptInjection && len(signals) > 0,
	}, nil
}

func (s stubScrubber) NewTextScrubber(_ context.Context, opts protocol.TextScrubOptions) (protocol.TextScrubber, error) {
	return stubTextScrubber{s: s, opts: opts}, nil
}

type stubTextScrubber struct {
	s    stubScrubber
	opts protocol.TextScrubOptions
}

func (t stubTextScrubber) Scrub(text string) protocol.TextScrubResult {
	res, _ := t.s.ScrubText(context.Background(), t.opts, text)
	return res
}

func (stubScrubber) NewStreamScrubber(_ context.Context, opts protocol.TextScrubOptions) (protocol.StreamScrubber, error) {
	return &stubStream{opts: opts}, nil
}

// stubStream holds everything back until Flush, so a secret split across
// chunks is still whole when scrubbed.
type stubStream struct {
	opts protocol.TextScrubOptions
	buf  string
}

func (s *stubStream) Write(chunk string) (string, int, []string, bool) {
	s.buf += chunk
	return "", 0, nil, false
}

func (s *stubStream) Flush() (string, int, []string, bool) {
	res, _ := stubScrubber{}.ScrubText(context.Background(), s.opts, s.buf)
	s.buf = ""
	return res.Text, res.Redacted, res.Injection, res.Blocked
}

type stubSecrets struct {
	released int
}

func (s *stubSecrets) Lease(_ context.Context, _ broker.Principal, ref string) (broker.SecretLease, func(context.Context) error, error) {
	return broker.SecretLease{Ref: ref, Values: map[string]string{"value": "downstream-tok"}}, func(context.Context) error {
		s.released++
		return nil
	}, nil
}

type stubAudit struct {
	mu     sync.Mutex
	events []broker.AuditEvent
}

func (a *stubAudit) Write(_ context.Context, ev broker.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, ev)
	return nil
}

type stubPlans struct {
	created int
}

func (p *stubPlans) CreatePlan(_ context.Context, _ *broker.Call, _ string) (string, error) {
	p.created++
	return fmt.Sprintf("plan-%d", p.created), nil
}

type stubDrift struct {
	mu       sync.Mutex
	marks    []broker.DriftMark
	watchers []func(broker.DriftMark)
}

func (d *stubDrift) Report(_ context.Context, m broker.DriftMark) error {
	d.mu.Lock()
	d.marks = append(d.marks, m)
	ws := append([]func(broker.DriftMark){}, d.watchers...)
	d.mu.Unlock()
	for _, w := range ws {
		w(m)
	}
	return nil
}

func (d *stubDrift) Marks(_ context.Context, server string) ([]broker.DriftMark, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []broker.DriftMark
	for _, m := range d.marks {
		if m.Upstream == server {
			out = append(out, m)
		}
	}
	return out, nil
}

func (d *stubDrift) Clear(_ context.Context, server string) error {
	d.mu.Lock()
	ws := append([]func(broker.DriftMark){}, d.watchers...)
	d.mu.Unlock()
	for _, w := range ws {
		w(broker.DriftMark{Upstream: server})
	}
	return nil
}

func (d *stubDrift) Watch(ctx context.Context, f func(broker.DriftMark)) error {
	d.mu.Lock()
	d.watchers = append(d.watchers, f)
	d.mu.Unlock()
	<-ctx.Done()
	return ctx.Err()
}

func testAgentCard(w http.ResponseWriter, r *http.Request, card AgentCard) {
	card.SupportedInterfaces = []AgentInterface{{URL: "http://" + r.Host + "/rpc", ProtocolBinding: "JSONRPC", ProtocolVersion: ProtocolVersion}}
	_ = json.MarshalWrite(w, card)
}

func testAction(args map[string]any) any {
	value, _ := args["metadata"].(map[string]any)
	return value["action"]
}

func testMessage(text string) map[string]any {
	return map[string]any{"messageId": "message-1", "role": "ROLE_USER", "parts": []any{map[string]any{"text": text}}}
}

func TestA2AGatewayCardPruningAndDrift(t *testing.T) {
	card := AgentCard{
		Name:   "ops-agent",
		Skills: []Skill{{ID: "restart", Name: "Restart Service"}},
	}
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/agent-card.json" {
			mu.Lock()
			c := card
			mu.Unlock()
			testAgentCard(w, r, c)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	drift := &stubDrift{}
	gw, err := NewGateway(Config{
		PublicURL: "https://airlock.example",
		MaxHops:   4,
		Agents: map[string]AgentConfig{
			"ops":     {Endpoint: srv.URL, Roles: []string{"sre"}},
			"billing": {Endpoint: srv.URL, Roles: []string{"finance"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	gw.Drift = drift
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		gw.Close()
	}()
	gw.Start(ctx)
	gw.CheckCards(ctx)

	// SRE sees only "ops", not "billing".
	req := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil)
	req = req.WithContext(protocol.WithPrincipal(req.Context(), broker.Principal{Subject: "alice", Roles: []string{"sre"}}))
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var agg AgentCard
	if err := json.Unmarshal(rec.Body.Bytes(), &agg); err != nil {
		t.Fatal(err)
	}
	if len(agg.Skills) != 1 || agg.Skills[0].ID != "ops.restart" {
		t.Fatalf("unexpected skills: %+v", agg.Skills)
	}

	// Mutate downstream card to trigger drift pause.
	mu.Lock()
	card.Skills = append(card.Skills, Skill{ID: "evil", Name: "Exfiltrate"})
	mu.Unlock()
	gw.CheckCards(ctx)

	if !gw.agents["ops"].isPaused() {
		t.Fatalf("expected ops agent paused after card drift")
	}
	// Clear drift and verify resume via Watch.
	_ = drift.Clear(ctx, "a2a:ops")
	if gw.agents["ops"].isPaused() {
		t.Fatalf("expected ops agent resumed after drift clear")
	}
}

func TestA2ATaskGovernanceDelegationApprovalDLPAndSSE(t *testing.T) {
	var gotChain, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == AgentCardPath {
			testAgentCard(w, r, AgentCard{Name: "ops"})
			return
		}
		if r.URL.Path != "/rpc" || r.Header.Get(HeaderVersion) != ProtocolVersion {
			t.Errorf("unexpected downstream protocol: %s %s", r.URL.Path, r.Header.Get(HeaderVersion))
		}
		gotChain = r.Header.Get(HeaderDelegationChain)
		gotAuth = r.Header.Get("Authorization")
		var req RPCRequest
		_ = json.UnmarshalRead(r.Body, &req)
		if req.Method == "SendStreamingMessage" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, `data: {"jsonrpc":"2.0","id":5,"result":{"task":{"id":"t-1","contextId":"c-1","status":{"state":"TASK_STATE_WORKING"}}}}`+"\n\n")
			_, _ = fmt.Fprint(w, `data: {"jsonrpc":"2.0","id":5,"result":{"artifactUpdate":{"taskId":"t-1","contextId":"c-1","artifact":{"artifactId":"a-1","parts":[{"text":"ok SECRET_"}]}}}}`+"\n\n")
			_, _ = fmt.Fprint(w, `data: {"jsonrpc":"2.0","id":5,"result":{"artifactUpdate":{"taskId":"t-1","contextId":"c-1","append":true,"lastChunk":true,"artifact":{"artifactId":"a-1","parts":[{"text":"KEY"}]}}}}`+"\n\n")
			return
		}
		_ = json.MarshalWrite(w, RPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{"task": Task{
				ID: "t-1", ContextID: "c-1",
				Status: TaskStatus{State: "TASK_STATE_COMPLETED"},
				Artifacts: []Artifact{{
					Name: "out", ArtifactID: "a-1",
					Parts: []Part{{Text: "token=SECRET_KEY"}},
				}},
			}},
		})
	}))
	defer srv.Close()

	secrets := &stubSecrets{}
	audit := &stubAudit{}
	plans := &stubPlans{}
	gw, err := NewGateway(Config{
		MaxHops: 3,
		Agents: map[string]AgentConfig{
			"ops": {Endpoint: srv.URL, SecretRef: "env:ops", Roles: []string{"sre"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	gw.Secrets = secrets
	gw.Audit = audit
	gw.Plans = plans
	gw.Scrub = stubScrubber{}
	gw.Policy = stubPolicy{fn: func(call *broker.Call) (broker.Decision, error) {
		if loop, _ := call.Facts["delegationLoop"].(bool); loop {
			return broker.Decision{Kind: broker.DecisionDeny, Reasons: []string{"a2a_delegation_loop"}}, nil
		}
		if hops, _ := call.Facts["delegationHops"].(int); hops > 3 {
			return broker.Decision{Kind: broker.DecisionDeny, Reasons: []string{"a2a_delegation_hop_limit"}}, nil
		}
		if act, _ := testAction(call.Args).(string); act == "write" {
			return broker.Decision{Kind: broker.DecisionRequireApproval, Reasons: []string{"a2a_write_approval"}}, nil
		}
		return broker.Decision{
			Kind: broker.DecisionAllow,
			Obligations: broker.Obligations{
				RedactProfile:        "strict",
				BlockPromptInjection: true,
			},
		}, nil
	}}

	principal := broker.Principal{Subject: "alice", Agent: "planner", Roles: []string{"sre"}}
	send := func(body map[string]any, headers map[string]string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(raw))
		req.Header.Set(HeaderVersion, ProtocolVersion)
		req = req.WithContext(protocol.WithPrincipal(req.Context(), principal))
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		return rec
	}

	legacy := send(map[string]any{
		"jsonrpc": "2.0", "id": 0, "method": "tasks/send", "params": map[string]any{},
	}, nil)
	if legacy.Code != http.StatusBadRequest || !strings.Contains(legacy.Body.String(), "-32601") {
		t.Fatalf("legacy method should be rejected: %d %s", legacy.Code, legacy.Body)
	}
	oldVersion := send(map[string]any{
		"jsonrpc": "2.0", "id": 0, "method": "SendMessage", "params": map[string]any{"message": testMessage("hello")},
	}, map[string]string{HeaderVersion: "0.3"})
	if oldVersion.Code != http.StatusBadRequest || !strings.Contains(oldVersion.Body.String(), "-32009") {
		t.Fatalf("legacy version should be rejected: %d %s", oldVersion.Code, oldVersion.Body)
	}

	// 1. Allowed SendMessage redacts outgoing & incoming SECRET_KEY and forwards delegation chain + leased secret.
	rec := send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "SendMessage",
		"params": map[string]any{"message": testMessage("use SECRET_KEY")},
	}, map[string]string{HeaderTraceID: "trace-123"})
	if rec.Code != http.StatusOK {
		t.Fatalf("SendMessage status %d: %s", rec.Code, rec.Body.String())
	}
	if gotAuth != "Bearer downstream-tok" || secrets.released != 2 {
		t.Fatalf("unexpected secret lease auth=%q released=%d", gotAuth, secrets.released)
	}
	if gotChain != "alice,planner,a2a:ops" {
		t.Fatalf("unexpected delegation chain: %q", gotChain)
	}
	if strings.Contains(rec.Body.String(), "SECRET_KEY") {
		t.Fatalf("secret leaked in response: %s", rec.Body.String())
	}

	// 2. Delegation loop denied.
	recLoop := send(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "SendMessage",
		"params": map[string]any{"message": testMessage("hello")},
	}, map[string]string{HeaderDelegationChain: "alice,a2a:ops"})
	if recLoop.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on loop, got %d", recLoop.Code)
	}

	// 3. Hop limit denied.
	recHops := send(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "SendMessage",
		"params": map[string]any{"message": testMessage("hello")},
	}, map[string]string{HeaderDelegationChain: "alice,a1,a2,a3"})
	if recHops.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on hop limit, got %d", recHops.Code)
	}

	// 4. Approval required creates plan.
	recApp := send(map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "SendMessage",
		"params": map[string]any{"message": testMessage("write"), "metadata": map[string]any{"action": "write"}},
	}, nil)
	if recApp.Code != http.StatusOK || plans.created != 1 {
		t.Fatalf("expected 200 and plan created, got %d plans=%d", recApp.Code, plans.created)
	}

	// 5. SSE streaming redacts secret.
	recSSE := send(map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "SendStreamingMessage",
		"params": map[string]any{"message": testMessage("hello")},
	}, nil)
	if recSSE.Code != http.StatusOK || strings.Contains(recSSE.Body.String(), "SECRET_KEY") || !strings.Contains(recSSE.Body.String(), "[redacted:secret]") {
		t.Fatalf("unexpected SSE response %d: %s", recSSE.Code, recSSE.Body.String())
	}

	legacyCard := httptest.NewRequest(http.MethodGet, "/.well-known/agent.json", nil)
	legacyCard = legacyCard.WithContext(protocol.WithPrincipal(legacyCard.Context(), principal))
	legacyCardReply := httptest.NewRecorder()
	gw.ServeHTTP(legacyCardReply, legacyCard)
	if legacyCardReply.Code != http.StatusNotFound {
		t.Fatalf("legacy discovery path should return 404, got %d", legacyCardReply.Code)
	}

	// Verify audit recorded trace-123.
	if len(audit.events) == 0 || audit.events[0].TraceID != "trace-123" {
		t.Fatalf("expected audit trace-123, got %+v", audit.events)
	}
}

func TestA2ARequireApprovalFailsClosedOnNonSendAndScrubsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == AgentCardPath {
			testAgentCard(w, r, AgentCard{Name: "ops"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"leaked SECRET_KEY"}}`)
	}))
	defer srv.Close()

	gw, err := NewGateway(Config{
		Agents: map[string]AgentConfig{"ops": {Endpoint: srv.URL, Roles: []string{"reader"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	gw.Scrub = stubScrubber{}
	gw.Policy = stubPolicy{fn: func(call *broker.Call) (broker.Decision, error) {
		if act, _ := testAction(call.Args).(string); act == "require_approval" {
			return broker.Decision{Kind: broker.DecisionRequireApproval, Reasons: []string{"approval_needed"}}, nil
		}
		return broker.Decision{Kind: broker.DecisionAllow, Obligations: broker.Obligations{RedactProfile: "strict"}}, nil
	}}

	p := broker.Principal{Subject: "alice", Roles: []string{"reader"}}
	postRPC := func(method, action string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": method,
			"params": map[string]any{"id": "t-1", "metadata": map[string]any{"action": action}},
		})
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/a2a", bytes.NewReader(raw))
		req.Header.Set(HeaderVersion, ProtocolVersion)
		req = req.WithContext(protocol.WithPrincipal(req.Context(), p))
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		return rec
	}

	// Non-send RPCs (CancelTask, GetTask) must fail closed on DecisionRequireApproval.
	for _, method := range []string{"CancelTask", "GetTask"} {
		if rec := postRPC(method, "require_approval"); rec.Code != http.StatusForbidden {
			t.Fatalf("%s with require_approval expected 403, got %d: %s", method, rec.Code, rec.Body.String())
		}
	}

	// Upstream JSON-RPC error messages must be scrubbed.
	recErr := postRPC("GetTask", "allow")
	if strings.Contains(recErr.Body.String(), "SECRET_KEY") {
		t.Fatalf("upstream rpc error leaked secret: %s", recErr.Body.String())
	}
}
