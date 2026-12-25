package llm

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/dataplane/connector"
)

type stubPolicy struct {
	fn func(call *broker.Call) (broker.Decision, error)
}

func (s stubPolicy) Evaluate(_ context.Context, call *broker.Call) (broker.Decision, error) {
	return s.fn(call)
}

type stubSecrets struct {
	mu       sync.Mutex
	released int
}

func (s *stubSecrets) Lease(_ context.Context, _ broker.Principal, ref string) (broker.SecretLease, func(context.Context) error, error) {
	return broker.SecretLease{Ref: ref, Values: map[string]string{"value": "provider-key-" + ref}}, func(context.Context) error {
		s.mu.Lock()
		s.released++
		s.mu.Unlock()
		return nil
	}, nil
}

type stubScrubber struct{}

func (stubScrubber) ScrubText(_ context.Context, opts protocol.TextScrubOptions, text string) (protocol.TextScrubResult, error) {
	redacted := 0
	out := text
	if strings.Contains(out, "SECRET_TOKEN") {
		out = strings.ReplaceAll(out, "SECRET_TOKEN", "[redacted:token]")
		redacted++
	}
	var sig []string
	if strings.Contains(out, "ignore previous instructions") {
		sig = append(sig, "prompt_injection")
	}
	return protocol.TextScrubResult{
		Text:      out,
		Redacted:  redacted,
		Injection: sig,
		Blocked:   opts.BlockPromptInjection && len(sig) > 0,
	}, nil
}

type stubStreamScrubber struct {
	buf      string
	blockInj bool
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
	return &stubStreamScrubber{blockInj: opts.BlockPromptInjection}, nil
}

func (s *stubStreamScrubber) Write(chunk string) (string, int, []string, bool) {
	s.buf += chunk
	// Hold back 16 bytes and cut at whitespace to reassemble split secrets across frames.
	if len(s.buf) <= 16 {
		return "", 0, nil, false
	}
	cut := strings.LastIndexByte(s.buf[:len(s.buf)-16], ' ')
	if cut <= 0 {
		return "", 0, nil, false
	}
	emit := s.buf[:cut+1]
	s.buf = s.buf[cut+1:]
	return s.scrub(emit)
}

func (s *stubStreamScrubber) Flush() (string, int, []string, bool) {
	emit := s.buf
	s.buf = ""
	if emit == "" {
		return "", 0, nil, false
	}
	return s.scrub(emit)
}

func (s *stubStreamScrubber) scrub(text string) (string, int, []string, bool) {
	red := 0
	if strings.Contains(text, "SECRET_TOKEN") {
		text = strings.ReplaceAll(text, "SECRET_TOKEN", "[redacted:token]")
		red++
	}
	var sig []string
	if strings.Contains(text, "ignore previous instructions") {
		sig = append(sig, "prompt_injection")
	}
	return text, red, sig, s.blockInj && len(sig) > 0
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

func TestLLMFailoverOpenAIAndAnthropicAndStreamingDLP(t *testing.T) {
	// Primary OpenAI backend returns 503 to trigger failover to backup OpenAI.
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer primary.Close()

	var gotBackupAuth string
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBackupAuth = r.Header.Get("Authorization")
		var req map[string]any
		_ = json.UnmarshalRead(r.Body, &req)
		if stream, _ := req["stream"].(bool); stream {
			w.Header().Set("Content-Type", "text/event-stream")
			// Split SECRET_TOKEN across 3 SSE frames.
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"here is SEC\"}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"RET_TOKEN\"}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\" and more padding to flush\"}}],\"usage\":{\"total_tokens\":42}}\n\n")
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}
		_ = json.MarshalWrite(w, map[string]any{
			"id": "chatcmpl-1",
			"choices": []any{
				map[string]any{"message": map[string]any{"role": "assistant", "content": "ok SECRET_TOKEN"}},
			},
			"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
		})
	}))
	defer backup.Close()

	var gotAnthropicKey string
	anthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAnthropicKey = r.Header.Get("x-api-key")
		_ = json.MarshalWrite(w, map[string]any{
			"id":      "msg-1",
			"content": []any{map[string]any{"type": "text", "text": "hello from claude"}},
			"usage":   map[string]any{"input_tokens": 8, "output_tokens": 4},
		})
	}))
	defer anthSrv.Close()

	secrets := &stubSecrets{}
	audit := &stubAudit{}
	proxy, err := NewProxy(Config{
		DefaultRedactProfile: "strict",
		Providers: map[string]ProviderConfig{
			"p1":     {Kind: KindOpenAI, BaseURL: primary.URL, SecretRef: "env:p1", Sensitivity: SensitivityPublic},
			"p2":     {Kind: KindOpenAI, BaseURL: backup.URL, SecretRef: "env:p2", Sensitivity: SensitivityInternal},
			"claude": {Kind: KindAnthropic, BaseURL: anthSrv.URL, SecretRef: "env:claude", Sensitivity: SensitivityInternal},
		},
		Routes: map[string]RouteConfig{
			"smart-gpt": {
				Roles: []string{"eng"},
				Targets: []TargetConfig{
					{Provider: "p1", Model: "gpt-4o", Priority: 1},
					{Provider: "p2", Model: "gpt-4o-backup", Priority: 2},
				},
			},
			"claude-sonnet": {
				Roles:   []string{"eng"},
				Targets: []TargetConfig{{Provider: "claude", Model: "claude-3-7-sonnet", Priority: 1}},
			},
		},
		Quotas: Quotas{RPMPerPrincipal: 10, TokensPerMinutePrincipal: 1000},
	}, &connector.MemoryCounter{})
	if err != nil {
		t.Fatal(err)
	}
	proxy.Secrets = secrets
	proxy.Audit = audit
	proxy.Scrub = stubScrubber{}
	proxy.Policy = stubPolicy{fn: func(call *broker.Call) (broker.Decision, error) {
		llmFacts := call.Facts["llm"].(map[string]any)
		if llmFacts["providerSensitivity"] == "public" && llmFacts["dataSensitivity"] == "P0" {
			return broker.Decision{Kind: broker.DecisionDeny, Reasons: []string{"llm_public_model_sensitive_data"}}, nil
		}
		return broker.Decision{
			Kind:        broker.DecisionAllow,
			Obligations: broker.Obligations{RedactProfile: "strict", BlockPromptInjection: true},
		}, nil
	}}

	p := broker.Principal{Subject: "alice", Agent: "coder", Roles: []string{"eng"}}

	// 1. P0 sensitivity skips public p1 via OPA policy and routes directly to internal p2, redacting SECRET_TOKEN.
	body, _ := json.Marshal(map[string]any{
		"model":    "smart-gpt",
		"messages": []any{map[string]any{"role": "user", "content": "check SECRET_TOKEN"}},
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
	req.Header.Set("X-Airlock-Data-Sensitivity", "P0")
	req = req.WithContext(protocol.WithPrincipal(req.Context(), p))
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if gotBackupAuth != "Bearer provider-key-env:p2" {
		t.Fatalf("expected leased backup key, got %q", gotBackupAuth)
	}
	if strings.Contains(rec.Body.String(), "SECRET_TOKEN") {
		t.Fatalf("secret leaked in response: %s", rec.Body.String())
	}

	// 2. Streaming SSE splits SECRET_TOKEN across frames and redacts it before emission.
	sBody, _ := json.Marshal(map[string]any{
		"model":    "smart-gpt",
		"stream":   true,
		"messages": []any{map[string]any{"role": "user", "content": "hi"}},
	})
	sReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(sBody))
	sReq = sReq.WithContext(protocol.WithPrincipal(sReq.Context(), p))
	sRec := httptest.NewRecorder()
	proxy.ServeHTTP(sRec, sReq)
	if sRec.Code != http.StatusOK || strings.Contains(sRec.Body.String(), "SECRET_TOKEN") || !strings.Contains(sRec.Body.String(), "[redacted:token]") {
		t.Fatalf("unexpected SSE output %d: %s", sRec.Code, sRec.Body.String())
	}

	// 3. Anthropic /v1/messages uses x-api-key.
	aBody, _ := json.Marshal(map[string]any{
		"model":    "claude-sonnet",
		"messages": []any{map[string]any{"role": "user", "content": "hi"}},
	})
	aReq := httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(aBody))
	aReq = aReq.WithContext(protocol.WithPrincipal(aReq.Context(), p))
	aRec := httptest.NewRecorder()
	proxy.ServeHTTP(aRec, aReq)
	if aRec.Code != http.StatusOK || gotAnthropicKey != "provider-key-env:claude" {
		t.Fatalf("unexpected anthropic response %d key=%q", aRec.Code, gotAnthropicKey)
	}

	// 4. Audit should contain metadata without plaintext prompt.
	if len(audit.events) < 3 {
		t.Fatalf("expected >= 3 audit events, got %d", len(audit.events))
	}
	for _, ev := range audit.events {
		if strings.Contains(ev.Reason, "check") {
			t.Fatalf("plaintext prompt leaked to audit: %+v", ev)
		}
	}
}

func TestLLMQuotaExceeded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.MarshalWrite(w, map[string]any{"id": "1"})
	}))
	defer srv.Close()

	proxy, err := NewProxy(Config{
		Providers: map[string]ProviderConfig{"p1": {Kind: KindOpenAI, BaseURL: srv.URL}},
		Routes:    map[string]RouteConfig{"m1": {Targets: []TargetConfig{{Provider: "p1", Model: "m1"}}, Roles: []string{"reader"}}},
		Quotas:    Quotas{RPMPerPrincipal: 1},
	}, &connector.MemoryCounter{})
	if err != nil {
		t.Fatal(err)
	}
	proxy.Policy = stubPolicy{fn: func(*broker.Call) (broker.Decision, error) {
		return broker.Decision{Kind: broker.DecisionAllow}, nil
	}}

	p := broker.Principal{Subject: "alice", Roles: []string{"reader"}}
	callOnce := func() int {
		b, _ := json.Marshal(map[string]any{"model": "m1", "messages": []any{}})
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(b))
		req = req.WithContext(protocol.WithPrincipal(req.Context(), p))
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := callOnce(); code != http.StatusOK {
		t.Fatalf("first call expected 200, got %d", code)
	}
	if code := callOnce(); code != http.StatusTooManyRequests {
		t.Fatalf("second call expected 429, got %d", code)
	}
}

type sharedCounter struct {
	mu   sync.Mutex
	vals map[string]int64
}

func (c *sharedCounter) Incr(_ context.Context, key string, _ time.Duration) (int64, error) {
	return c.IncrBy(context.Background(), key, 1, 0)
}

func (c *sharedCounter) IncrBy(_ context.Context, key string, delta int64, _ time.Duration) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.vals[key] += delta
	return c.vals[key], nil
}

func (c *sharedCounter) Get(_ context.Context, key string) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.vals[key], nil
}

func (c *sharedCounter) Reset(_ context.Context, key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.vals, key)
	return nil
}

func TestLLMSharedCounterTPMQuotaAndStreamFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		// Stream without usage field to exercise OutputTokens byte-based fallback.
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\""+strings.Repeat("a", 120)+"\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()

	counter := &sharedCounter{vals: map[string]int64{}}
	proxy, err := NewProxy(Config{
		Providers: map[string]ProviderConfig{"p1": {Kind: KindOpenAI, BaseURL: srv.URL}},
		Routes:    map[string]RouteConfig{"m1": {Targets: []TargetConfig{{Provider: "p1", Model: "m1"}}, Roles: []string{"reader"}}},
		Quotas:    Quotas{TokensPerMinutePrincipal: 25},
	}, counter)
	if err != nil {
		t.Fatal(err)
	}
	proxy.Policy = stubPolicy{fn: func(*broker.Call) (broker.Decision, error) {
		return broker.Decision{Kind: broker.DecisionAllow}, nil
	}}

	p := broker.Principal{Subject: "alice", Roles: []string{"reader"}}
	callStream := func() int {
		b, _ := json.Marshal(map[string]any{"model": "m1", "stream": true, "messages": []any{}})
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(b))
		req = req.WithContext(protocol.WithPrincipal(req.Context(), p))
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		return rec.Code
	}
	// First call emits 120 bytes (~30 tokens), exceeding 25 TPM for subsequent call.
	if code := callStream(); code != http.StatusOK {
		t.Fatalf("first call expected 200, got %d", code)
	}
	if code := callStream(); code != http.StatusTooManyRequests {
		t.Fatalf("second call expected 429 due to shared TPM quota, got %d", code)
	}
}

type failingHistory struct{}

func (failingHistory) Append(context.Context, string, broker.HistoryEntry, int, time.Duration) error {
	return nil
}
func (failingHistory) Load(context.Context, string) (broker.HistorySnapshot, error) {
	return broker.HistorySnapshot{}, errors.New("redis down")
}

type stubHistory map[string]broker.HistorySnapshot

func (h stubHistory) Append(context.Context, string, broker.HistoryEntry, int, time.Duration) error {
	return nil
}
func (h stubHistory) Load(_ context.Context, key string) (broker.HistorySnapshot, error) {
	return h[key], nil
}

func TestLLMSessionTaintAndLeaseLifecycle(t *testing.T) {
	var seenLeaseReleasedAtRequest bool
	secrets := &stubSecrets{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secrets.mu.Lock()
		seenLeaseReleasedAtRequest = secrets.released > 0
		secrets.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"id":"1","choices":[{"message":{"content":"ok"}}]}`)
	}))
	defer srv.Close()

	proxy, err := NewProxy(Config{
		Providers: map[string]ProviderConfig{
			"p1": {Kind: KindOpenAI, BaseURL: srv.URL, SecretRef: "vault:k", Sensitivity: SensitivityPublic},
		},
		Routes: map[string]RouteConfig{"m1": {Targets: []TargetConfig{{Provider: "p1", Model: "m1"}}, Roles: []string{"reader"}}},
	}, &connector.MemoryCounter{})
	if err != nil {
		t.Fatal(err)
	}
	proxy.Secrets = secrets

	var seenTainted bool
	proxy.Policy = stubPolicy{fn: func(call *broker.Call) (broker.Decision, error) {
		if llmFacts, ok := call.Facts["llm"].(map[string]any); ok {
			seenTainted, _ = llmFacts["sessionTainted"].(bool)
		}
		if seenTainted {
			return broker.Decision{Kind: broker.DecisionDeny, Reasons: []string{"tainted"}}, nil
		}
		return broker.Decision{Kind: broker.DecisionAllow}, nil
	}}

	p := broker.Principal{Subject: "alice", Roles: []string{"reader"}} // empty SessionID -> subject key
	proxy.History = stubHistory{
		broker.HistoryKey(p): {Redacted: true},
	}

	post := func() int {
		b, _ := json.Marshal(map[string]any{"model": "m1", "messages": []any{}})
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/chat/completions", bytes.NewReader(b))
		req = req.WithContext(protocol.WithPrincipal(req.Context(), p))
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		return rec.Code
	}

	// 1. Tainted subject with empty SessionID must be detected and denied.
	if code := post(); code != http.StatusForbidden || !seenTainted {
		t.Fatalf("expected 403 and sessionTainted=true, got code=%d tainted=%v", code, seenTainted)
	}

	// 2. History.Load error must fail closed (503).
	proxy.History = failingHistory{}
	if code := post(); code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on history error, got %d", code)
	}

	// 3. Clean history: lease must remain active during downstream HTTP request and release afterwards.
	proxy.History = stubHistory{}
	if code := post(); code != http.StatusOK {
		t.Fatalf("expected 200, got %d", code)
	}
	if seenLeaseReleasedAtRequest {
		t.Fatal("credential lease was released before downstream request completed")
	}
	secrets.mu.Lock()
	released := secrets.released
	secrets.mu.Unlock()
	if released != 1 {
		t.Fatalf("expected lease released once after response, got %d", released)
	}
}

func TestTokenQuotaReservesBudgetAcrossConcurrentRequests(t *testing.T) {
	counter := &sharedCounter{vals: map[string]int64{}}
	tracker := NewQuotaTracker(Quotas{TokensPerMinutePrincipal: 10}, counter)
	principal := broker.Principal{Subject: "alice"}
	settle, err := tracker.ReserveTokens(t.Context(), principal, 6)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tracker.ReserveTokens(t.Context(), principal, 6); err == nil {
		t.Fatal("in-flight input did not count against the shared quota")
	}
	settle(2)
	if _, err := tracker.ReserveTokens(t.Context(), principal, 8); err != nil {
		t.Fatalf("unused reservation was not released: %v", err)
	}
}

func TestForwardSSEStreamMultilineData(t *testing.T) {
	sse := "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}],\n" +
		"data: \"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"total_tokens\":5}}\n\n" +
		"data: [DONE]\n\n"
	rec := httptest.NewRecorder()
	sum := forwardSSEStream(t.Context(), rec, strings.NewReader(sse), nil, protocol.TextScrubOptions{}, nil)
	if sum.readErr != nil {
		t.Fatalf("unexpected readErr: %v", sum.readErr)
	}
	if sum.usage.TotalTokens != 5 {
		t.Fatalf("expected usage.TotalTokens=5 from multiline SSE frame, got %d", sum.usage.TotalTokens)
	}
}
