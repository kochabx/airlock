package a2a

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"airlock/internal/broker"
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
		tr := &http.Transport{}
		if ac.CAFile != "" || ac.CertFile != "" || ac.KeyFile != "" {
			tlsCfg, err := broker.ClientTLS(ac.CAFile, ac.CertFile, ac.KeyFile)
			if err != nil {
				return nil, fmt.Errorf("a2a agent %q tls: %w", name, err)
			}
			tr.TLSClientConfig = tlsCfg
		}
		agents[name] = &agentState{
			cfg:        ac,
			client:     &http.Client{Timeout: timeout, Transport: tr},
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

// ServeHTTP handles /.well-known/agent.json and /a2a.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	principal, ok := broker.PrincipalFromContext(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/.well-known/agent.json":
		writeJSON(w, http.StatusOK, g.AggregatedCard(principal))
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
	switch req.Method {
	case "tasks/send", "tasks/sendSubscribe", "tasks/get", "tasks/cancel":
	default:
		writeRPCError(w, http.StatusBadRequest, req.ID, -32601, "method not found", nil)
		return
	}

	target, _ := req.Params["agent"].(string)
	if target == "" {
		writeRPCError(w, http.StatusBadRequest, req.ID, -32602, "params.agent is required", nil)
		return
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
		writeRPCError(w, http.StatusForbidden, req.ID, -32003, "agent not visible to principal", nil)
		return
	}
	if agent.isPaused() {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: broker.DecisionDeny, outcome: broker.OutcomeSchemaPaused, reason: "agent_card_drift_paused",
		})
		writeRPCError(w, http.StatusServiceUnavailable, req.ID, -32004, "target agent paused due to card drift", nil)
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
		writeRPCError(w, http.StatusServiceUnavailable, req.ID, -32003, "policy engine unavailable", nil)
		return
	}
	decision, err := g.Policy.Evaluate(r.Context(), call)
	if err != nil {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: broker.DecisionDeny, outcome: broker.OutcomeRejected, reason: "policy_error",
		})
		writeRPCError(w, http.StatusForbidden, req.ID, -32003, "policy evaluation failed", nil)
		return
	}
	call.Decision = decision

	if decision.Kind == broker.DecisionDeny {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeRejected, reason: decision.Reason(),
		})
		writeRPCError(
			w, http.StatusForbidden, req.ID, -32003,
			"denied by policy: "+decision.Reason(), map[string]any{"traceId": traceID},
		)
		return
	}
	if decision.Kind == broker.DecisionRequireApproval && (req.Method == "tasks/send" || req.Method == "tasks/sendSubscribe") {
		if g.Plans == nil {
			writeRPCError(w, http.StatusForbidden, req.ID, -32003, "approval required but plan desk unavailable", nil)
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
		writeJSON(w, http.StatusAccepted, RPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"status":  "approval_required",
				"planId":  planID,
				"traceId": traceID,
				"reason":  decision.Reason(),
			},
		})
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
			writeRPCError(w, http.StatusForbidden, req.ID, -32003, err.Error(), map[string]any{"traceId": traceID})
			return
		}
	}

	start := time.Now()
	fwdBytes, err := json.Marshal(req)
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, req.ID, -32700, "marshal error", nil)
		return
	}
	downURL := strings.TrimRight(agent.cfg.Endpoint, "/") + "/a2a"
	downReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, downURL, bytes.NewReader(fwdBytes))
	if err != nil {
		writeRPCError(w, http.StatusBadGateway, req.ID, -32002, "invalid downstream request", nil)
		return
	}
	downReq.Header.Set("Content-Type", "application/json")
	downReq.Header.Set(HeaderDelegationChain, strings.Join(chain, ","))
	downReq.Header.Set(HeaderTraceID, traceID)
	if agent.cfg.SecretRef != "" && g.Secrets != nil {
		lease, release, err := g.Secrets.Lease(r.Context(), principal, agent.cfg.SecretRef)
		if err != nil {
			g.recordAudit(r.Context(), a2aAuditEntry{
				principal: principal, target: target, traceID: traceID,
				decision: decision.Kind, outcome: broker.OutcomeDownstreamError, reason: "secret_lease_failed",
			})
			writeRPCError(w, http.StatusBadGateway, req.ID, -32002, "credential lease failed", nil)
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
		writeRPCError(w, http.StatusBadGateway, req.ID, -32002, "downstream agent error", nil)
		return
	}
	defer resp.Body.Close()

	if req.Method == "tasks/sendSubscribe" && strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		g.forwardSSE(w, r, resp, principal, target, traceID, decision, scrubOpts, start)
		return
	}
	g.forwardJSONResponse(w, r, resp, req.ID, principal, target, traceID, decision, scrubOpts, start)
}

func (g *Gateway) forwardJSONResponse(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	reqID any,
	principal broker.Principal,
	target, traceID string,
	decision broker.Decision,
	scrubOpts broker.TextScrubOptions,
	start time.Time,
) {
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxDownstreamPayload+1))
	ms := time.Since(start).Milliseconds()
	if err != nil || len(respBody) > maxDownstreamPayload {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeDownstreamError,
			reason: "downstream_read_error", ms: ms,
		})
		writeRPCError(w, http.StatusBadGateway, reqID, -32002, "invalid downstream response", nil)
		return
	}
	if resp.StatusCode >= 400 {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeDownstreamError,
			reason: fmt.Sprintf("http_%d", resp.StatusCode), ms: ms,
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(respBody)
		return
	}

	var rpcResp RPCResponse
	if err := json.Unmarshal(respBody, &rpcResp); err != nil {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeDownstreamError,
			reason: "invalid_json_rpc", ms: ms,
		})
		writeRPCError(w, http.StatusBadGateway, reqID, -32002, "malformed downstream JSON-RPC", nil)
		return
	}

	var signals []string
	if g.Scrub != nil && rpcResp.Result != nil {
		var blocked bool
		rpcResp.Result, signals, blocked, err = g.scrubAny(r.Context(), scrubOpts, rpcResp.Result)
		if err != nil {
			writeRPCError(w, http.StatusBadGateway, reqID, -32002, "egress scrub failed", nil)
			return
		}
		if blocked {
			g.recordAudit(r.Context(), a2aAuditEntry{
				principal: principal, target: target, traceID: traceID,
				decision: decision.Kind, outcome: broker.OutcomeInjectionWithheld,
				reason: "prompt_injection", ms: ms, signals: signals,
			})
			writeRPCError(
				w, http.StatusForbidden, reqID, -32003,
				"response withheld: prompt injection detected", map[string]any{"traceId": traceID},
			)
			return
		}
	}
	g.recordAudit(r.Context(), a2aAuditEntry{
		principal: principal, target: target, traceID: traceID,
		decision: decision.Kind, outcome: broker.OutcomeSuccess, ms: ms, signals: signals,
	})
	writeJSON(w, http.StatusOK, rpcResp)
}

func (g *Gateway) forwardSSE(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	principal broker.Principal,
	target, traceID string,
	decision broker.Decision,
	scrubOpts broker.TextScrubOptions,
	start time.Time,
) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), maxDownstreamPayload)
	var signals []string
	blocked := false
	for scanner.Scan() {
		line := scanner.Text()
		if data, ok := strings.CutPrefix(line, "data:"); ok && g.Scrub != nil {
			trimmed := strings.TrimSpace(data)
			if trimmed != "" && trimmed != "[DONE]" {
				res, err := g.Scrub.ScrubText(r.Context(), scrubOpts, trimmed)
				if err != nil || res.Blocked {
					blocked = true
					if err == nil {
						signals = append(signals, res.Injection...)
					}
					_, _ = fmt.Fprintf(w, "data: {\"error\":\"withheld_by_egress\"}\n\n")
					if flusher != nil {
						flusher.Flush()
					}
					break
				}
				signals = append(signals, res.Injection...)
				line = "data: " + res.Text
			}
		}
		_, _ = fmt.Fprintln(w, line)
		if flusher != nil && line == "" {
			flusher.Flush()
		}
	}
	outcome := broker.OutcomeSuccess
	reason := ""
	if blocked {
		outcome = broker.OutcomeInjectionWithheld
		reason = "prompt_injection"
	}
	g.recordAudit(r.Context(), a2aAuditEntry{
		principal: principal, target: target, traceID: traceID,
		decision: decision.Kind, outcome: outcome, reason: reason,
		ms: time.Since(start).Milliseconds(), signals: signals,
	})
}

func (g *Gateway) scrubParams(ctx context.Context, opts broker.TextScrubOptions, params map[string]any) error {
	for k, v := range params {
		if k == "agent" {
			continue
		}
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

func (g *Gateway) recordAudit(ctx context.Context, e a2aAuditEntry) {
	mctx := context.WithoutCancel(ctx)
	a2aTasksTotal.Add(mctx, 1, metric.WithAttributes(
		attribute.String("agent", e.target),
		attribute.String("outcome", e.outcome),
	))
	if g.Audit == nil {
		return
	}
	_ = g.Audit.Write(mctx, broker.AuditEvent{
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
	if id := strings.TrimSpace(r.Header.Get(HeaderTraceID)); id != "" {
		return id
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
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
	writeJSON(w, status, RPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &RPCError{Code: code, Message: message, Data: data},
	})
}
