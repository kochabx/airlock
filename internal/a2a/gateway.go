package a2a

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/netguard"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

var a2aTasksTotal, _ = otel.Meter("airlock/a2a").Int64Counter("airlock.a2a.tasks.total")

const (
	defaultMaxHops       = 4
	defaultTimeout       = 30 * time.Second
	maxDownstreamPayload = 4 << 20 // 4 MiB
)

// Config configures the A2A gateway.
type Config struct {
	PublicURL       string
	MaxHops         int
	CardPollSeconds int
	Agents          map[string]AgentConfig
}

// AgentConfig describes one downstream A2A agent.
type AgentConfig struct {
	Endpoint       string
	SecretRef      string
	CAFile         string
	CertFile       string
	KeyFile        string
	Roles          []string
	Tenants        []string
	Access         broker.AccessLevel
	Approval       bool
	Impact         string
	PinnedCardHash string
	Timeout        time.Duration
}

// Gateway is the modular A2A protocol security gateway.
type Gateway struct {
	cfg     Config
	agents  map[string]*agentState
	Policy  broker.PolicyEngine
	Scrub   broker.ContentScrubber
	Secrets broker.SecretLeaser
	Audit   broker.AuditSink
	Plans   broker.PlanCreator
	Drift   broker.DriftStore
	Logger  *slog.Logger
	// Forensics records results when policy demands recordForensics.
	Forensics broker.ForensicsRecorder

	startOnce sync.Once
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

// NewGateway constructs an A2A Gateway from cfg.
func NewGateway(cfg Config) (*Gateway, error) {
	if cfg.MaxHops <= 0 {
		cfg.MaxHops = defaultMaxHops
	}
	agents := make(map[string]*agentState, len(cfg.Agents))
	for name, ac := range cfg.Agents {
		timeout := ac.Timeout
		if timeout <= 0 {
			timeout = defaultTimeout
		}
		opts := netguard.TransportOptions{ResponseHeaderTimeout: timeout}
		if ac.CAFile != "" || ac.CertFile != "" || ac.KeyFile != "" {
			tlsCfg, err := broker.ClientTLS(ac.CAFile, ac.CertFile, ac.KeyFile)
			if err != nil {
				return nil, fmt.Errorf("a2a agent %q tls: %w", name, err)
			}
			opts.TLS = tlsCfg
		}
		agents[name] = &agentState{
			cfg:     ac,
			timeout: timeout,
			// Streams may run long: headers are bounded by the transport,
			// unary calls by a per-request deadline.
			client:     &http.Client{Transport: netguard.NewTransport(opts), CheckRedirect: netguard.NoRedirect},
			pinnedHash: ac.PinnedCardHash,
		}
	}
	return &Gateway{cfg: cfg, agents: agents}, nil
}

func (g *Gateway) logger() *slog.Logger {
	if g.Logger != nil {
		return g.Logger
	}
	return slog.New(slog.DiscardHandler)
}

// ServeHTTP handles /.well-known/agent-card.json and /a2a.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	principal, ok := broker.PrincipalFromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == AgentCardPath:
		w.Header().Set("Cache-Control", "private, no-store")
		publicURL := g.cfg.PublicURL
		if publicURL == "" {
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			publicURL = (&url.URL{Scheme: scheme, Host: r.Host}).String()
		}
		writeJSON(w, http.StatusOK, g.aggregatedCard(principal, publicURL))
	case r.Method == http.MethodPost && (r.URL.Path == "/a2a" || strings.HasPrefix(r.URL.Path, "/a2a/")):
		g.handleRPC(w, r, principal)
	default:
		http.NotFound(w, r)
	}
}

type a2aAuditEntry struct {
	principal broker.Principal
	target    string
	traceID   string
	decision  broker.DecisionKind
	outcome   string
	reason    string
	ms        int64
	signals   []string
}

func (g *Gateway) handleRPC(w http.ResponseWriter, r *http.Request, principal broker.Principal) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxDownstreamPayload+1))
	if err != nil || len(body) > maxDownstreamPayload {
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "invalid request body", nil)
		return
	}
	var req RPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "parse error", nil)
		return
	}
	if req.JSONRPC != "2.0" || !sameRPCID(req.ID, req.ID) {
		writeRPCError(w, http.StatusBadRequest, req.ID, -32600, "invalid JSON-RPC request", nil)
		return
	}
	if r.Header.Get(HeaderVersion) != ProtocolVersion {
		writeRPCError(w, http.StatusBadRequest, req.ID, -32009, "A2A-Version: 1.0 is required", nil)
		return
	}
	streaming := req.Method == "SendStreamingMessage" || req.Method == "SubscribeToTask"
	approvable := req.Method == "SendMessage" || req.Method == "SendStreamingMessage"
	switch req.Method {
	case "SendMessage", "SendStreamingMessage", "GetTask", "CancelTask", "SubscribeToTask":
	case "ListTasks":
		writeRPCError(w, http.StatusBadRequest, req.ID, -32004, "task listing is unavailable for shared downstream credentials", nil)
		return
	default:
		writeRPCError(w, http.StatusBadRequest, req.ID, -32601, "method not found", nil)
		return
	}
	if err := validateParams(req, approvable); err != nil {
		writeRPCError(w, http.StatusBadRequest, req.ID, -32602, err.Error(), nil)
		return
	}

	target, _ := strings.CutPrefix(r.URL.Path, "/a2a/")
	if r.URL.Path == "/a2a" {
		target = ""
		for name, candidate := range g.agents {
			if !broker.Visible(candidate.bindingMeta(name), principal) {
				continue
			}
			if target != "" {
				writeRPCError(w, http.StatusBadRequest, req.ID, -32602, "select an agent using /a2a/{agent}", nil)
				return
			}
			target = name
		}
	}
	agent, ok := g.agents[target]
	if !ok {
		writeRPCError(w, http.StatusNotFound, req.ID, -32001, "unknown target agent", nil)
		return
	}
	meta := agent.bindingMeta(target)
	traceID := traceIDFrom(r)
	if !broker.Visible(meta, principal) {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: broker.DecisionDeny, outcome: broker.OutcomeRejected, reason: "role_or_tenant_denied",
		})
		writeRPCError(w, http.StatusForbidden, req.ID, -32000, "agent not visible to principal", nil)
		return
	}
	if agent.isPaused() {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: broker.DecisionDeny, outcome: broker.OutcomeSchemaPaused, reason: "agent_card_drift_paused",
		})
		writeRPCError(w, http.StatusServiceUnavailable, req.ID, -32000, "target agent paused due to card drift", nil)
		return
	}

	chain, loop := buildDelegationChain(principal, r.Header.Get(HeaderDelegationChain), target)
	hops := max(len(chain)-1, 0)
	call := &broker.Call{
		TraceID:   traceID,
		Timestamp: time.Now(),
		Kind:      broker.KindA2ATask,
		Name:      req.Method + ":" + target,
		Principal: principal,
		Args:      req.Params,
		Binding:   meta,
		Access:    meta.Access,
		Facts: map[string]any{
			"delegationChain": chain,
			"delegationHops":  hops,
			"delegationLoop":  loop,
			"maxHops":         g.cfg.MaxHops,
			"a2aMethod":       req.Method,
			"targetAgent":     target,
		},
	}

	if g.Policy == nil {
		writeRPCError(w, http.StatusServiceUnavailable, req.ID, -32000, "policy engine unavailable", nil)
		return
	}
	decision, err := g.Policy.Evaluate(r.Context(), call)
	if err != nil {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: broker.DecisionDeny, outcome: broker.OutcomeRejected, reason: "policy_error",
		})
		writeRPCError(w, http.StatusForbidden, req.ID, -32000, "policy evaluation failed", nil)
		return
	}
	call.Decision = decision

	if decision.Kind == broker.DecisionDeny {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeRejected, reason: decision.Reason(),
		})
		writeRPCError(
			w, http.StatusForbidden, req.ID, -32000,
			"denied by policy: "+decision.Reason(), map[string]any{"traceId": traceID},
		)
		return
	}
	if reason := broker.UnhonoredObligation(decision.Obligations); reason != "" {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: broker.DecisionDeny, outcome: broker.OutcomeRejected, reason: reason,
		})
		writeRPCError(w, http.StatusForbidden, req.ID, -32000, "denied: "+reason, map[string]any{"traceId": traceID})
		return
	}
	if decision.Kind != broker.DecisionAllow && (decision.Kind != broker.DecisionRequireApproval || !approvable) {
		// Fail closed: only an allow, or an approval for a method that can
		// be planned, may proceed.
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeRejected, reason: "approval_unsupported_for_method",
		})
		writeRPCError(w, http.StatusForbidden, req.ID, -32000,
			"denied: "+req.Method+" cannot be approved", map[string]any{"traceId": traceID})
		return
	}
	if decision.Kind == broker.DecisionRequireApproval {
		if g.Plans == nil {
			writeRPCError(w, http.StatusForbidden, req.ID, -32000, "approval required but plan desk unavailable", nil)
			return
		}
		planID, err := g.Plans.CreatePlan(r.Context(), call, "")
		if err != nil {
			writeRPCError(w, http.StatusInternalServerError, req.ID, -32000, "failed to create approval plan", nil)
			return
		}
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomePlanned, reason: decision.Reason(),
		})
		response := RPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
			"task": Task{ID: planID, ContextID: traceID, Status: TaskStatus{State: "TASK_STATE_INPUT_REQUIRED"},
				Metadata: map[string]any{"airlock": map[string]any{
					"planId": planID, "traceId": traceID, "reason": decision.Reason(),
				}}},
		}}
		if streaming {
			w.Header().Set("Content-Type", "text/event-stream")
			raw, _ := json.Marshal(response)
			_ = broker.WriteSSEData(w, "", string(raw))
		} else {
			writeJSON(w, http.StatusOK, response)
		}
		return
	}

	// Govern outgoing message parts before forwarding to downstream A2A agent.
	scrubOpts := broker.TextScrubOptions{
		RedactProfile:        decision.Obligations.RedactProfile,
		Pseudonymize:         decision.Obligations.Pseudonymize,
		SessionID:            principal.SessionID,
		BlockPromptInjection: decision.Obligations.BlockPromptInjection,
	}
	if scrubOpts.RedactProfile == "" {
		scrubOpts.RedactProfile = broker.RedactStandard
	}
	if g.Scrub != nil {
		if err := g.scrubParams(r.Context(), scrubOpts, req.Params); err != nil {
			g.recordAudit(r.Context(), a2aAuditEntry{
				principal: principal, target: target, traceID: traceID,
				decision: decision.Kind, outcome: broker.OutcomeInjectionWithheld, reason: "outgoing_blocked",
			})
			writeRPCError(w, http.StatusForbidden, req.ID, -32000, err.Error(), map[string]any{"traceId": traceID})
			return
		}
	}

	start := time.Now()
	fwdBytes, err := json.Marshal(req)
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, req.ID, -32700, "marshal error", nil)
		return
	}
	downURL, err := g.agentEndpoint(r.Context(), target, agent)
	if err != nil {
		writeRPCError(w, http.StatusBadGateway, req.ID, -32006, "verified A2A 1.0 endpoint unavailable", nil)
		return
	}
	ctx := r.Context()
	if !streaming {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, agent.timeout)
		defer cancel()
	}
	downReq, err := http.NewRequestWithContext(ctx, http.MethodPost, downURL, bytes.NewReader(fwdBytes))
	if err != nil {
		writeRPCError(w, http.StatusBadGateway, req.ID, -32000, "invalid downstream request", nil)
		return
	}
	downReq.Header.Set("Content-Type", "application/json")
	downReq.Header.Set(HeaderVersion, ProtocolVersion)
	if extensions := r.Header.Values("A2A-Extensions"); len(extensions) > 0 {
		downReq.Header["A2a-Extensions"] = extensions
	}
	if streaming {
		downReq.Header.Set("Accept", "text/event-stream")
	} else {
		downReq.Header.Set("Accept", "application/json")
	}
	downReq.Header.Set(HeaderDelegationChain, strings.Join(chain, ","))
	downReq.Header.Set(HeaderTraceID, traceID)
	if agent.cfg.SecretRef != "" && g.Secrets != nil {
		lease, release, err := g.Secrets.Lease(r.Context(), principal, agent.cfg.SecretRef)
		if err != nil {
			g.recordAudit(r.Context(), a2aAuditEntry{
				principal: principal, target: target, traceID: traceID,
				decision: decision.Kind, outcome: broker.OutcomeDownstreamError, reason: "secret_lease_failed",
			})
			writeRPCError(w, http.StatusBadGateway, req.ID, -32000, "credential lease failed", nil)
			return
		}
		defer func() { _ = release(context.WithoutCancel(r.Context())) }()
		if tok := leaseToken(lease); tok != "" {
			downReq.Header.Set("Authorization", "Bearer "+tok)
		}
	}

	resp, err := agent.client.Do(downReq)
	if err != nil {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeDownstreamError,
			reason: "downstream_unreachable", ms: time.Since(start).Milliseconds(),
		})
		writeRPCError(w, http.StatusBadGateway, req.ID, -32000, "downstream agent error", nil)
		return
	}
	defer resp.Body.Close()

	if streaming && resp.StatusCode == http.StatusOK && strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		if err := broker.RecordForensics(g.Forensics, decision, traceID, map[string]any{
			"agent": target, "request": req, "response": "stream",
		}); err != nil {
			g.recordAudit(r.Context(), a2aAuditEntry{
				principal: principal, target: target, traceID: traceID,
				decision: decision.Kind, outcome: broker.OutcomeError, reason: "forensics_unavailable",
				ms: time.Since(start).Milliseconds(),
			})
			writeRPCError(w, http.StatusServiceUnavailable, req.ID, -32000, "forensic record unavailable", nil)
			return
		}
		g.forwardSSE(w, r, resp, req.ID, principal, target, traceID, decision, scrubOpts, start)
		return
	}
	g.forwardJSONResponse(w, r, resp, req, principal, target, traceID, decision, scrubOpts, start)
}

func (g *Gateway) forwardJSONResponse(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	request RPCRequest,
	principal broker.Principal,
	target, traceID string,
	decision broker.Decision,
	scrubOpts broker.TextScrubOptions,
	start time.Time,
) {
	reqID := request.ID
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxDownstreamPayload+1))
	ms := time.Since(start).Milliseconds()
	if err != nil || len(respBody) > maxDownstreamPayload {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeDownstreamError,
			reason: "downstream_read_error", ms: ms,
		})
		writeRPCError(w, http.StatusBadGateway, reqID, -32000, "invalid downstream response", nil)
		return
	}

	var rpcResp RPCResponse
	if err := json.Unmarshal(respBody, &rpcResp); err != nil || !validResponse(rpcResp, request) || (resp.StatusCode >= 400 && rpcResp.Error == nil) {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeDownstreamError,
			reason: "invalid_json_rpc", ms: ms,
		})
		writeRPCError(w, http.StatusBadGateway, reqID, -32006, "malformed downstream JSON-RPC", nil)
		return
	}

	var signals []string
	if g.Scrub != nil && rpcResp.Error != nil {
		msg, sig, blocked, err := g.scrubAny(r.Context(), scrubOpts, rpcResp.Error.Message)
		data, sig2, blocked2, err2 := g.scrubAny(r.Context(), scrubOpts, rpcResp.Error.Data)
		if err != nil || err2 != nil || blocked || blocked2 {
			writeRPCError(w, http.StatusBadGateway, reqID, -32000, "downstream error withheld by egress", nil)
			return
		}
		rpcResp.Error.Message, _ = msg.(string)
		rpcResp.Error.Data = data
		signals = append(signals, sig...)
		signals = append(signals, sig2...)
	}
	if g.Scrub != nil && rpcResp.Result != nil {
		var blocked bool
		var sig []string
		rpcResp.Result, sig, blocked, err = g.scrubAny(r.Context(), scrubOpts, rpcResp.Result)
		signals = append(signals, sig...)
		if err != nil {
			writeRPCError(w, http.StatusBadGateway, reqID, -32000, "egress scrub failed", nil)
			return
		}
		if blocked {
			g.recordAudit(r.Context(), a2aAuditEntry{
				principal: principal, target: target, traceID: traceID,
				decision: decision.Kind, outcome: broker.OutcomeInjectionWithheld,
				reason: "prompt_injection", ms: ms, signals: signals,
			})
			writeRPCError(
				w, http.StatusForbidden, reqID, -32000,
				"response withheld: prompt injection detected", map[string]any{"traceId": traceID},
			)
			return
		}
	}
	if err := broker.RecordForensics(g.Forensics, decision, traceID, map[string]any{
		"agent": target, "response": rpcResp,
	}); err != nil {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeError, reason: "forensics_unavailable", ms: ms,
		})
		writeRPCError(w, http.StatusServiceUnavailable, reqID, -32000, "forensic record unavailable", nil)
		return
	}
	outcome := broker.OutcomeSuccess
	reason := ""
	if rpcResp.Error != nil {
		outcome = broker.OutcomeDownstreamError
		reason = fmt.Sprintf("rpc_%d", rpcResp.Error.Code)
	}

	if err := g.writeAudit(r.Context(), a2aAuditEntry{
		principal: principal, target: target, traceID: traceID,
		decision: decision.Kind, outcome: outcome, reason: reason, ms: ms, signals: signals,
	}); err != nil {
		// The result is released only once its audit record has landed.
		writeRPCError(w, http.StatusServiceUnavailable, reqID, -32000, "audit unavailable", nil)
		return
	}
	writeJSON(w, resp.StatusCode, rpcResp)
}

func (g *Gateway) forwardSSE(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	requestID any,
	principal broker.Principal,
	target, traceID string,
	decision broker.Decision,
	scrubOpts broker.TextScrubOptions,
	start time.Time,
) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	sf := &a2aStream{g: g, ctx: r.Context(), w: w, opts: scrubOpts, requestID: requestID, channels: map[string]*a2aChannel{}}
	sf.flusher, _ = w.(http.Flusher)
	readErr := sf.run(resp.Body)
	outcome := broker.OutcomeSuccess
	reason := ""
	switch {
	case sf.blocked:
		outcome = broker.OutcomeInjectionWithheld
		reason = "prompt_injection"
	case readErr != nil:
		outcome = broker.OutcomeDownstreamError
		reason = "stream_read_error"
	}
	g.recordAudit(r.Context(), a2aAuditEntry{
		principal: principal, target: target, traceID: traceID,
		decision: decision.Kind, outcome: outcome, reason: reason,
		ms: time.Since(start).Milliseconds(), signals: sf.signals,
	})
}

// a2aStream governs a SendStreamingMessage event stream. Artifact text
// parts arrive as chunks (append: true), so each artifact part gets its own
// sliding-window StreamScrubber; every other string is scrubbed whole, and
// frames are re-emitted with newlines escaped into separate data: lines.
type a2aStream struct {
	g         *Gateway
	ctx       context.Context
	w         http.ResponseWriter
	flusher   http.Flusher
	opts      broker.TextScrubOptions
	requestID any
	channels  map[string]*a2aChannel
	order     []string
	signals   []string
	blocked   bool
}

type a2aChannel struct {
	ss       broker.StreamScrubber
	template map[string]any
}

func (s *a2aStream) emit(event, payload string) {
	_ = broker.WriteSSEData(s.w, event, payload)
	if s.flusher != nil {
		s.flusher.Flush()
	}
}

func (s *a2aStream) withhold() {
	s.blocked = true
	s.emitError(-32000, "withheld by egress")
}

func (s *a2aStream) emitError(code int, message string) {
	raw, _ := json.Marshal(RPCResponse{JSONRPC: "2.0", ID: s.requestID, Error: &RPCError{Code: code, Message: message}})
	s.emit("", string(raw))
}

func (s *a2aStream) run(body io.Reader) error {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, 64*1024), maxDownstreamPayload)
	var data strings.Builder
	var taskID, contextID string
	first := true
	for scanner.Scan() {
		line := scanner.Text()
		if line != "" {
			if value, ok := strings.CutPrefix(line, "data:"); ok {
				if data.Len()+len(value)+1 > maxDownstreamPayload {
					s.emitError(-32006, "downstream event exceeds limit")
					return errors.New("downstream event exceeds limit")
				}
				data.WriteString(strings.TrimPrefix(value, " "))
				data.WriteByte('\n')
			}
			continue
		}
		if data.Len() == 0 {
			continue
		}
		payload := data.String()
		data.Reset()
		var doc map[string]any
		if json.Unmarshal([]byte(payload), &doc) != nil || !validStreamFrame(doc, s.requestID) {
			s.emitError(-32006, "invalid A2A 1.0 downstream event")
			return errors.New("invalid A2A 1.0 downstream event")
		}
		result, _ := doc["result"].(map[string]any)
		if doc["error"] == nil {
			if first {
				task, _ := result["task"].(map[string]any)
				taskID, _ = task["id"].(string)
				contextID, _ = task["contextId"].(string)
				if task == nil && result["message"] == nil {
					s.emitError(-32006, "stream must begin with a task or message")
					return errors.New("missing initial task or message")
				}
			} else {
				update, ok := result["artifactUpdate"].(map[string]any)
				if !ok {
					update, _ = result["statusUpdate"].(map[string]any)
				}
				if update["taskId"] != taskID || update["contextId"] != contextID {
					s.emitError(-32006, "stream update does not match its initial task")
					return errors.New("unexpected task update")
				}
			}
		}
		first = false
		done := doc["error"] != nil || terminalStreamResult(result)
		if s.g.Scrub == nil {
			s.emit("", payload)
			if done {
				return nil
			}
			continue
		}
		if done && doc["error"] == nil && s.flushAll() {
			return nil
		}
		if s.frame(doc) || done {
			return nil
		}
	}
	if err := scanner.Err(); err != nil {
		s.emitError(-32006, "downstream stream interrupted")
		return err
	}
	if data.Len() != 0 {
		s.emitError(-32006, "incomplete downstream event")
		return errors.New("incomplete downstream event")
	}
	s.flushAll()
	return nil
}

func (s *a2aStream) frame(doc map[string]any) bool {
	parts := artifactParts(doc)
	if result, _ := doc["result"].(map[string]any); len(parts) > 0 {
		update, _ := result["artifactUpdate"].(map[string]any)
		appendChunk, _ := update["append"].(bool)
		if !appendChunk {
			for _, part := range parts {
				delete(s.channels, part.channel)
				s.order = slices.DeleteFunc(s.order, func(name string) bool { return name == part.channel })
			}
		}
	}
	texts := make([]string, len(parts))
	for i, p := range parts {
		texts[i] = p.text
		p.set("")
	}
	gov, sig, blocked, err := s.g.scrubAny(s.ctx, s.opts, doc)
	s.signals = append(s.signals, sig...)
	if err != nil || blocked {
		s.withhold()
		return true
	}
	doc, _ = gov.(map[string]any)
	fresh := artifactParts(doc)
	if doc == nil || len(fresh) != len(parts) {
		s.withhold()
		return true
	}
	for i, p := range fresh {
		ch, err := s.channel(p.channel, doc)
		if err != nil {
			s.withhold()
			return true
		}
		out, _, sig, blocked := ch.ss.Write(texts[i])
		s.signals = append(s.signals, sig...)
		if blocked {
			s.withhold()
			return true
		}
		if result, _ := doc["result"].(map[string]any); isLastArtifactChunk(result) {
			tail, _, extraSignals, blocked := ch.ss.Flush()
			s.signals = append(s.signals, extraSignals...)
			if blocked {
				s.withhold()
				return true
			}
			out += tail
			delete(s.channels, p.channel)
			s.order = slices.DeleteFunc(s.order, func(name string) bool { return name == p.channel })
		}
		p.set(out)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		s.withhold()
		return true
	}
	s.emit("", string(raw))
	return false
}

func (s *a2aStream) channel(name string, doc map[string]any) (*a2aChannel, error) {
	ch := s.channels[name]
	if ch == nil {
		if len(s.channels) >= 256 {
			return nil, errors.New("too many SSE stream channels")
		}
		ss, err := s.g.Scrub.NewStreamScrubber(s.ctx, s.opts)
		if err != nil {
			return nil, err
		}
		if ss == nil {
			return nil, errors.New("stream scrubber unavailable")
		}
		ch = &a2aChannel{ss: ss}
		s.channels[name] = ch
		s.order = append(s.order, name)
	}
	if doc != nil {
		var clone map[string]any
		raw, _ := json.Marshal(doc)
		_ = json.Unmarshal(raw, &clone)
		ch.template = clone
	}
	return ch, nil
}

// flushAll releases every channel's held-back text; true means withheld.
func (s *a2aStream) flushAll() bool {
	for _, name := range s.order {
		ch := s.channels[name]
		out, _, sig, blocked := ch.ss.Flush()
		s.signals = append(s.signals, sig...)
		if blocked {
			s.withhold()
			return true
		}
		if out == "" {
			continue
		}
		result, _ := ch.template["result"].(map[string]any)
		update, _ := result["artifactUpdate"].(map[string]any)
		update["append"] = true
		update["lastChunk"] = false
		for _, p := range artifactParts(ch.template) {
			if p.channel == name {
				p.set(out)
			} else {
				p.set("")
			}
		}
		raw, err := json.Marshal(ch.template)
		if err != nil {
			s.withhold()
			return true
		}
		s.emit("", string(raw))
	}
	clear(s.channels)
	s.order = nil
	return false
}

type textPart struct {
	channel string
	text    string
	set     func(string)
}

// artifactParts finds streamed text grouped by task, artifact and part.
func artifactParts(doc map[string]any) []textPart {
	result, _ := doc["result"].(map[string]any)
	update, _ := result["artifactUpdate"].(map[string]any)
	artifact, _ := update["artifact"].(map[string]any)
	id, _ := artifact["artifactId"].(string)
	taskID, _ := update["taskId"].(string)
	if taskID == "" || id == "" {
		return nil
	}
	parts, _ := artifact["parts"].([]any)
	var out []textPart
	for i, p := range parts {
		pm, _ := p.(map[string]any)
		text, ok := pm["text"].(string)
		if !ok {
			continue
		}
		out = append(out, textPart{
			channel: "artifact:" + strconv.Quote(taskID) + ":" + strconv.Quote(id) + ":" + strconv.Itoa(i),
			text:    text,
			set:     func(v string) { pm["text"] = v },
		})
	}
	return out
}

func (g *Gateway) scrubParams(ctx context.Context, opts broker.TextScrubOptions, params map[string]any) error {
	for k, v := range params {
		governed, _, blocked, err := g.scrubAny(ctx, opts, v)
		if err != nil {
			return err
		}
		if blocked {
			return fmt.Errorf("request withheld: prompt injection detected")
		}
		params[k] = governed
	}
	return nil
}

func (g *Gateway) scrubAny(ctx context.Context, opts broker.TextScrubOptions, v any) (any, []string, bool, error) {
	switch val := v.(type) {
	case string:
		res, err := g.Scrub.ScrubText(ctx, opts, val)
		if err != nil {
			return nil, nil, false, err
		}
		return res.Text, res.Injection, res.Blocked, nil
	case map[string]any:
		out := make(map[string]any, len(val))
		var allSig []string
		for k, item := range val {
			sub, sig, blocked, err := g.scrubAny(ctx, opts, item)
			if err != nil || blocked {
				return nil, sig, blocked, err
			}
			allSig = append(allSig, sig...)
			out[k] = sub
		}
		return out, allSig, false, nil
	case []any:
		out := make([]any, len(val))
		var allSig []string
		for i, item := range val {
			sub, sig, blocked, err := g.scrubAny(ctx, opts, item)
			if err != nil || blocked {
				return nil, sig, blocked, err
			}
			allSig = append(allSig, sig...)
			out[i] = sub
		}
		return out, allSig, false, nil
	default:
		return v, nil, false, nil
	}
}

// recordAudit counts the task and writes its audit record with a bounded
// timeout; callers releasing a result fail closed on the error.
// recordAudit writes a best-effort record (denials, failures): a failed
// write is logged by writeAudit and does not change the answer.
func (g *Gateway) recordAudit(ctx context.Context, e a2aAuditEntry) { _ = g.writeAudit(ctx, e) }

func (g *Gateway) writeAudit(ctx context.Context, e a2aAuditEntry) error {
	mctx := context.WithoutCancel(ctx)
	a2aTasksTotal.Add(mctx, 1, metric.WithAttributes(
		attribute.String("agent", e.target),
		attribute.String("outcome", e.outcome),
	))
	if g.Audit == nil {
		return nil
	}
	err := broker.WriteAudit(mctx, g.Audit, broker.AuditEvent{
		Time:         time.Now(),
		TraceID:      e.traceID,
		Principal:    e.principal.Subject,
		Agent:        e.principal.Agent,
		Tool:         driftUpstreamPrefix + e.target,
		Decision:     string(e.decision),
		Reason:       e.reason,
		Result:       e.outcome,
		DownstreamMS: e.ms,
		Injection:    e.signals,
	})
	if err != nil {
		g.logger().Error("a2a audit write failed", "trace_id", e.traceID, "err", err)
	}
	return err
}

// buildDelegationChain constructs [humanSubject, ...incoming, callingAgent, "a2a:"+target]
// and reports whether any hop repeats (a delegation loop).
func buildDelegationChain(p broker.Principal, incomingHeader, target string) ([]string, bool) {
	chain := make([]string, 0, 6)
	seen := map[string]bool{}
	loop := false
	add := func(hop string) {
		hop = strings.TrimSpace(hop)
		if hop == "" {
			return
		}
		if seen[hop] {
			loop = true
		}
		seen[hop] = true
		chain = append(chain, hop)
	}
	if incomingHeader == "" {
		add(p.Subject)
		if p.Agent != "" && p.Agent != p.Subject {
			add(p.Agent)
		}
	} else {
		parts := strings.Split(incomingHeader, ",")
		// Human principal root is immutable: always start with authenticated Subject
		// if the incoming header does not start with it.
		if len(parts) == 0 || strings.TrimSpace(parts[0]) != p.Subject {
			add(p.Subject)
		}
		for _, part := range parts {
			add(part)
		}
		if p.Agent != "" && !slices.Contains(chain, p.Agent) {
			add(p.Agent)
		}
	}
	add(driftUpstreamPrefix + target)
	return chain, loop
}

func traceIDFrom(r *http.Request) string {
	return broker.SanitizeTraceID(r.Header.Get(HeaderTraceID))
}

func leaseToken(lease broker.SecretLease) string {
	if v := lease.Values["value"]; v != "" {
		return v
	}
	return lease.Values["token"]
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, v)
}

func writeRPCError(w http.ResponseWriter, status int, id any, code int, message string, data any) {
	if data != nil {
		data = []any{map[string]any{
			"@type":  "type.googleapis.com/google.rpc.ErrorInfo",
			"domain": "airlock", "metadata": data,
		}}
	}
	writeJSON(w, status, RPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &RPCError{Code: code, Message: message, Data: data},
	})
}
