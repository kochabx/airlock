package llm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

var (
	llmMeter             = otel.Meter("airlock/llm")
	llmRequestsTotal, _  = llmMeter.Int64Counter("airlock.llm.requests.total")
	llmTokensTotal, _    = llmMeter.Int64Counter("airlock.llm.tokens.total")
	llmFailoversTotal, _ = llmMeter.Int64Counter("airlock.llm.failovers.total")
)

const (
	maxRequestBytes  = 8 << 20 // 8 MiB
	maxResponseBytes = 8 << 20 // 8 MiB
)

// Proxy is the modular multi-provider LLM routing and streaming DLP proxy.
type Proxy struct {
	cfg       Config
	router    *Router
	Quotas    *QuotaTracker
	Policy    broker.PolicyEngine
	Scrub     broker.ContentScrubber
	Secrets   broker.SecretLeaser
	Audit     broker.AuditSink
	History   broker.HistoryStore
	Forensics broker.ForensicsRecorder
	Logger    *slog.Logger
}

// NewProxy constructs an LLM Proxy from cfg.
func NewProxy(cfg Config, counter broker.Counter) (*Proxy, error) {
	router, err := NewRouter(cfg)
	if err != nil {
		return nil, err
	}
	return &Proxy{
		cfg:    cfg,
		router: router,
		Quotas: NewQuotaTracker(cfg.Quotas, counter),
	}, nil
}

// ServeHTTP handles /v1/models, /v1/chat/completions, /v1/responses, /v1/messages.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	principal, ok := broker.PrincipalFromContext(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/models":
		p.handleModels(w, principal)
	case r.Method == http.MethodPost && isCompletionPath(r.URL.Path):
		p.handleCompletion(w, r, principal)
	default:
		http.NotFound(w, r)
	}
}

func (p *Proxy) handleModels(w http.ResponseWriter, principal broker.Principal) {
	models := p.router.VisibleModels(principal)
	data := make([]map[string]any, 0, len(models))
	for _, m := range models {
		data = append(data, map[string]any{
			"id":       m,
			"object":   "model",
			"owned_by": "airlock",
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": data})
}

func isCompletionPath(path string) bool {
	return path == "/v1/chat/completions" || path == "/v1/responses" || path == "/v1/messages"
}

type targetAttempt struct {
	target   TargetConfig
	provider *providerState
	decision broker.Decision
}

type llmAuditEntry struct {
	principal  broker.Principal
	model      string
	provider   string
	traceID    string
	decision   broker.DecisionKind
	outcome    string
	reason     string
	ms         int64
	usage      tokenUsage
	redactions int
	signals    []string
}

func (p *Proxy) handleCompletion(w http.ResponseWriter, r *http.Request, principal broker.Principal) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	if err != nil || len(body) > maxRequestBytes {
		writeErr(w, http.StatusBadRequest, "invalid_request", "request body invalid or too large")
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body")
		return
	}
	modelAlias, _ := payload["model"].(string)
	if modelAlias == "" {
		writeErr(w, http.StatusBadRequest, "missing_model", "model is required")
		return
	}

	traceID := strings.TrimSpace(r.Header.Get(broker.HeaderTraceID))
	if traceID == "" {
		traceID = randomTraceID()
	}
	deny := func(status int, code, outcome, reason, message string) {
		p.recordAudit(r.Context(), llmAuditEntry{
			principal: principal, model: modelAlias, traceID: traceID,
			decision: broker.DecisionDeny, outcome: outcome, reason: reason,
		})
		writeErr(w, status, code, message)
	}

	candidates, _, ok := p.router.Candidates(modelAlias, principal)
	if !ok || len(candidates) == 0 {
		deny(http.StatusForbidden, "forbidden", broker.OutcomeRejected, "model_not_allowed",
			"model not found or not visible to principal")
		return
	}

	// Enforce RPM & pre-flight TPM quotas.
	if err := p.Quotas.CheckRPM(r.Context(), principal); err != nil {
		deny(http.StatusTooManyRequests, "rate_limit_exceeded", broker.OutcomeRateLimited, err.Error(), err.Error())
		return
	}
	estInput := max(len(body)/4, 1)
	if err := p.Quotas.CheckTokens(r.Context(), principal, estInput); err != nil {
		deny(http.StatusTooManyRequests, "token_quota_exceeded", broker.OutcomeRateLimited, err.Error(), err.Error())
		return
	}

	if p.Policy == nil {
		writeErr(w, http.StatusServiceUnavailable, "policy_unavailable", "policy engine unavailable")
		return
	}

	// Session taint lives under the same key the MCP pipeline writes; a
	// history that cannot be read fails the call closed.
	sessionTainted := false
	if p.History != nil {
		snap, err := p.History.Load(r.Context(), broker.HistoryKey(principal))
		if err != nil {
			deny(http.StatusServiceUnavailable, "history_unavailable", broker.OutcomeError, "history_unavailable",
				"policy history unavailable")
			return
		}
		sessionTainted = snap.Redacted || snap.Injection
	}
	dataSensitivity := strings.TrimSpace(r.Header.Get(broker.HeaderDataSensitivity))

	compliant, lastDenyReason := p.selectCompliantTargets(
		r.Context(), modelAlias, principal, traceID, dataSensitivity, sessionTainted, candidates,
	)
	if len(compliant) == 0 {
		if lastDenyReason == "" {
			lastDenyReason = "no_healthy_provider"
		}
		deny(http.StatusForbidden, broker.OutcomeRejected, broker.OutcomeRejected, lastDenyReason,
			"request blocked: "+lastDenyReason)
		return
	}

	// Scrub request payload once before dispatching (using the primary compliant
	// target's obligations or proxy defaults).
	primaryDec := compliant[0].decision
	scrubOpts := p.scrubOptionsFor(primaryDec, principal)

	reqRedactions := 0
	if p.Scrub != nil {
		var blocked bool
		reqRedactions, blocked, err = p.scrubRequestPayload(r.Context(), scrubOpts, payload)
		if err != nil {
			writeErr(w, http.StatusBadGateway, "egress_error", "request governance failed")
			return
		}
		if blocked {
			p.recordAudit(r.Context(), llmAuditEntry{
				principal: principal, model: modelAlias, traceID: traceID,
				decision: primaryDec.Kind, outcome: broker.OutcomeInjectionWithheld,
				reason: "prompt_injection_input", redactions: reqRedactions,
			})
			writeErr(w, http.StatusForbidden, "prompt_injection", "request withheld: prompt injection detected")
			return
		}
	}

	streamRequested, _ := payload["stream"].(bool)
	start := time.Now()
	lastReason, lastProvider := "no_healthy_provider", ""
	lastStatus, lastDecision := http.StatusBadGateway, primaryDec.Kind
	for _, att := range compliant {
		if p.attempt(w, r, att, attemptInput{
			modelAlias: modelAlias, traceID: traceID, principal: principal, payload: payload,
			scrubOpts: scrubOpts, reqRedactions: reqRedactions, start: start, stream: streamRequested,
		}, &lastReason, &lastStatus) {
			return
		}
		lastProvider, lastDecision = att.provider.name, att.decision.Kind
		recordFailoverMetric(r.Context(), modelAlias, att.provider.name)
	}
	// Every candidate failed: never answer with an empty 200.
	p.recordAudit(r.Context(), llmAuditEntry{
		principal: principal, model: modelAlias, provider: lastProvider, traceID: traceID,
		decision: lastDecision, outcome: broker.OutcomeDownstreamError,
		reason: lastReason, ms: time.Since(start).Milliseconds(), redactions: reqRedactions,
	})
	if lastReason == "circuit_open" {
		writeErr(w, http.StatusServiceUnavailable, broker.OutcomeCircuitOpen, "all LLM providers unavailable")
		return
	}
	writeErr(w, lastStatus, "provider_unreachable", "all LLM providers failed")
}

type attemptInput struct {
	modelAlias, traceID string
	principal           broker.Principal
	payload             map[string]any
	scrubOpts           broker.TextScrubOptions
	reqRedactions       int
	start               time.Time
	stream              bool
}

// attempt tries one provider. It takes that provider's breaker ticket
// itself and always returns it; true means a response was written.
func (p *Proxy) attempt(
	w http.ResponseWriter, r *http.Request, att targetAttempt, in attemptInput, lastReason *string, lastStatus *int,
) bool {
	health := broker.CallNeutral
	if prov := att.provider; prov.breaker != nil {
		ticket, err := prov.breaker.Allow()
		if err != nil {
			*lastReason = "circuit_open"
			return false
		}
		defer func() { prov.breaker.Done(ticket, health) }()
	}

	payload := maps.Clone(in.payload)
	payload["model"] = att.target.Model
	reqBytes, err := json.Marshal(payload)
	if err != nil {
		*lastReason = "marshal_error"
		return false
	}
	ctx := r.Context()
	if !in.stream {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, att.provider.timeout)
		defer cancel()
	}
	downURL := strings.TrimRight(att.provider.cfg.BaseURL, "/") + r.URL.Path
	downReq, err := http.NewRequestWithContext(ctx, http.MethodPost, downURL, bytes.NewReader(reqBytes))
	if err != nil {
		*lastReason = "invalid_provider_url"
		return false
	}
	downReq.Header.Set("Content-Type", "application/json")
	release, err := p.attachProviderAuth(r.Context(), downReq, att.provider.cfg, in.principal)
	if err != nil {
		*lastReason = "secret_lease_failed"
		return false
	}
	// The lease outlives the whole exchange, body included.
	defer func() { _ = release(context.WithoutCancel(r.Context())) }()

	if in.stream {
		// A stream cannot be withheld after the fact: record the request
		// before it leaves.
		if err := broker.RecordForensics(p.Forensics, att.decision, in.traceID, map[string]any{
			"model": in.modelAlias, "provider": att.provider.name, "request": payload, "response": "stream",
		}); err != nil {
			*lastReason, *lastStatus = "forensics_unavailable", http.StatusServiceUnavailable
			return false
		}
	}

	resp, err := att.provider.client.Do(downReq)
	if err != nil {
		health = broker.CallFailed
		*lastReason, *lastStatus = "provider_unreachable", http.StatusBadGateway
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		health = broker.CallFailed
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		*lastReason, *lastStatus = fmt.Sprintf("http_%d", resp.StatusCode), resp.StatusCode
		return false
	}
	health = broker.CallHealthy

	if resp.StatusCode >= 400 {
		p.forwardClientError(w, r, resp, att, in)
		return true
	}
	if in.stream && strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		p.handleStreamResponse(w, r, resp, att, in)
		return true
	}
	p.handleJSONResponse(w, r, resp, att, in, payload)
	return true
}

// forwardClientError relays an upstream 4xx with its body governed: an
// error message may echo the prompt, secrets included.
func (p *Proxy) forwardClientError(w http.ResponseWriter, r *http.Request, resp *http.Response, att targetAttempt, in attemptInput) {
	errBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	entry := llmAuditEntry{
		principal: in.principal, model: in.modelAlias, provider: att.provider.name, traceID: in.traceID,
		decision: att.decision.Kind, outcome: broker.OutcomeDownstreamError,
		reason: fmt.Sprintf("http_%d", resp.StatusCode), ms: time.Since(in.start).Milliseconds(),
		redactions: in.reqRedactions,
	}
	if p.Scrub != nil {
		var doc any
		if json.Unmarshal(errBody, &doc) == nil {
			gov, red, sig, blocked, err := p.scrubValue(r.Context(), in.scrubOpts, doc)
			if err != nil || blocked {
				p.recordAudit(r.Context(), entry)
				writeErr(w, resp.StatusCode, "provider_error", "upstream LLM provider rejected the request")
				return
			}
			entry.redactions += red
			entry.signals = sig
			errBody, _ = json.Marshal(gov)
		} else {
			res, err := p.Scrub.ScrubText(r.Context(), in.scrubOpts, string(errBody))
			if err != nil || res.Blocked {
				p.recordAudit(r.Context(), entry)
				writeErr(w, resp.StatusCode, "provider_error", "upstream LLM provider rejected the request")
				return
			}
			entry.redactions += res.Redacted
			writeErr(w, resp.StatusCode, "provider_error", res.Text)
			p.recordAudit(r.Context(), entry)
			return
		}
	}
	p.recordAudit(r.Context(), entry)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(errBody)
}

// selectCompliantTargets evaluates policy for every candidate. Breaker
// tickets are taken later, one at a time, by attempt.
func (p *Proxy) selectCompliantTargets(
	ctx context.Context,
	modelAlias string,
	principal broker.Principal,
	traceID, dataSensitivity string,
	sessionTainted bool,
	candidates []TargetConfig,
) ([]targetAttempt, string) {
	var compliant []targetAttempt
	var lastDenyReason string
	for _, cand := range candidates {
		prov := p.router.providers[cand.Provider]
		if prov == nil {
			continue
		}
		sens := prov.cfg.Sensitivity
		if sens == "" {
			sens = SensitivityPublic
		}
		call := &broker.Call{
			TraceID:   traceID,
			Timestamp: time.Now(),
			Kind:      broker.KindLLM,
			Name:      modelAlias,
			Principal: principal,
			Binding: broker.BindingMeta{
				Kind:      broker.KindLLM,
				Name:      modelAlias,
				Access:    broker.AccessRead,
				Connector: cand.Provider,
				SecretRef: prov.cfg.SecretRef,
			},
			Access: broker.AccessRead,
			Facts: map[string]any{
				"llm": map[string]any{
					"route":               modelAlias,
					"provider":            cand.Provider,
					"providerKind":        prov.cfg.Kind,
					"providerSensitivity": sens,
					"model":               cand.Model,
					"dataSensitivity":     dataSensitivity,
					"sessionTainted":      sessionTainted,
				},
			},
		}
		dec, err := p.Policy.Evaluate(ctx, call)
		if err != nil {
			lastDenyReason = "policy_error"
			continue
		}
		if dec.Kind != broker.DecisionAllow {
			lastDenyReason = dec.Reason()
			continue
		}
		if reason := broker.UnhonoredObligation(dec.Obligations); reason != "" {
			lastDenyReason = reason
			continue
		}
		compliant = append(compliant, targetAttempt{target: cand, provider: prov, decision: dec})
	}
	return compliant, lastDenyReason
}

func (p *Proxy) scrubOptionsFor(dec broker.Decision, principal broker.Principal) broker.TextScrubOptions {
	opts := broker.TextScrubOptions{
		RedactProfile:        dec.Obligations.RedactProfile,
		Pseudonymize:         dec.Obligations.Pseudonymize || p.cfg.Pseudonymize,
		SessionID:            principal.SessionID,
		BlockPromptInjection: dec.Obligations.BlockPromptInjection,
	}
	if opts.RedactProfile == "" {
		opts.RedactProfile = p.cfg.DefaultRedactProfile
	}
	if opts.RedactProfile == "" {
		opts.RedactProfile = broker.RedactStandard
	}
	return opts
}

func (p *Proxy) handleStreamResponse(w http.ResponseWriter, r *http.Request, resp *http.Response, att targetAttempt, in attemptInput) {
	var scrubDoc func(context.Context, any) (any, int, []string, bool, error)
	if p.Scrub != nil {
		scrubDoc = func(ctx context.Context, v any) (any, int, []string, bool, error) {
			return p.scrubValue(ctx, in.scrubOpts, v)
		}
	}
	sum := forwardSSEStream(r.Context(), w, resp.Body, p.Scrub, in.scrubOpts, scrubDoc)
	p.Quotas.RecordTokens(r.Context(), in.principal, sum.usage.TotalTokens)
	outcome := broker.OutcomeSuccess
	reason := ""
	switch {
	case sum.blocked:
		outcome = broker.OutcomeInjectionWithheld
		reason = "prompt_injection"
	case sum.readErr != nil:
		outcome = broker.OutcomeDownstreamError
		reason = "stream_read_error"
	}
	p.recordAudit(r.Context(), llmAuditEntry{
		principal: in.principal, model: in.modelAlias, provider: att.provider.name, traceID: in.traceID,
		decision: att.decision.Kind, outcome: outcome, reason: reason,
		ms: time.Since(in.start).Milliseconds(), usage: sum.usage,
		redactions: in.reqRedactions + sum.redactions, signals: sum.signals,
	})
}

func (p *Proxy) handleJSONResponse(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	att targetAttempt,
	in attemptInput,
	payload map[string]any,
) {
	entry := llmAuditEntry{
		principal: in.principal, model: in.modelAlias, provider: att.provider.name, traceID: in.traceID,
		decision: att.decision.Kind, redactions: in.reqRedactions,
	}
	fail := func(status int, code, reason, message string) {
		entry.outcome, entry.reason = broker.OutcomeDownstreamError, reason
		entry.ms = time.Since(in.start).Milliseconds()
		p.recordAudit(r.Context(), entry)
		writeErr(w, status, code, message)
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(respBody) > maxResponseBytes {
		fail(http.StatusBadGateway, "provider_error", "invalid_upstream_response", "invalid upstream response")
		return
	}
	var respDoc map[string]any
	if err := json.Unmarshal(respBody, &respDoc); err != nil {
		fail(http.StatusBadGateway, "provider_error", "malformed_upstream_json", "malformed upstream JSON")
		return
	}
	extractUsageFromFrame(respDoc, &entry.usage)
	p.Quotas.RecordTokens(r.Context(), in.principal, entry.usage.TotalTokens)

	if p.Scrub != nil {
		red, signals, blocked, err := p.scrubResponsePayload(r.Context(), in.scrubOpts, respDoc)
		entry.redactions += red
		entry.signals = signals
		if err != nil {
			fail(http.StatusBadGateway, "egress_error", "egress_error", "response governance failed")
			return
		}
		if blocked {
			entry.outcome, entry.reason = broker.OutcomeInjectionWithheld, "prompt_injection"
			entry.ms = time.Since(in.start).Milliseconds()
			p.recordAudit(r.Context(), entry)
			writeErr(w, http.StatusForbidden, "prompt_injection", "response withheld: prompt injection detected")
			return
		}
	}

	if err := broker.RecordForensics(p.Forensics, att.decision, in.traceID, map[string]any{
		"model":    in.modelAlias,
		"provider": att.provider.name,
		"request":  payload,
		"response": respDoc,
	}); err != nil {
		fail(http.StatusServiceUnavailable, "forensics_unavailable", "forensics_unavailable", "forensic record unavailable")
		return
	}

	entry.outcome = broker.OutcomeSuccess
	entry.ms = time.Since(in.start).Milliseconds()
	// The response is released only once its audit record has landed.
	if err := p.writeAudit(r.Context(), entry); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
		return
	}
	writeJSON(w, http.StatusOK, respDoc)
}

func recordFailoverMetric(ctx context.Context, model, provider string) {
	llmFailoversTotal.Add(context.WithoutCancel(ctx), 1, metric.WithAttributes(
		attribute.String("model", model),
		attribute.String("from_provider", provider),
	))
}

// attachProviderAuth sets the provider credential on req. The returned
// release revokes the lease; the caller defers it until the response body
// is closed.
func (p *Proxy) attachProviderAuth(
	ctx context.Context, req *http.Request, cfg ProviderConfig, principal broker.Principal,
) (func(context.Context) error, error) {
	noop := func(context.Context) error { return nil }
	// Never forward agent credentials to downstream LLM providers.
	req.Header.Del("Authorization")
	if cfg.SecretRef == "" || p.Secrets == nil {
		return noop, nil
	}
	lease, release, err := p.Secrets.Lease(ctx, principal, cfg.SecretRef)
	if err != nil {
		return noop, err
	}
	if release == nil {
		release = noop
	}
	tok := lease.Values["value"]
	if tok == "" {
		tok = lease.Values["token"]
	}
	if tok == "" {
		_ = release(context.WithoutCancel(ctx))
		return noop, fmt.Errorf("empty credential lease for %s", cfg.SecretRef)
	}
	if cfg.Kind == KindAnthropic {
		req.Header.Set("x-api-key", tok)
		if req.Header.Get("anthropic-version") == "" {
			req.Header.Set("anthropic-version", "2023-06-01")
		}
	} else {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	return release, nil
}

func (p *Proxy) scrubRequestPayload(ctx context.Context, opts broker.TextScrubOptions, doc map[string]any) (int, bool, error) {
	totalRed := 0
	for _, field := range []string{"messages", "input", "system", "prompt"} {
		v, exists := doc[field]
		if !exists {
			continue
		}
		gov, red, _, blocked, err := p.scrubValue(ctx, opts, v)
		if err != nil || blocked {
			return totalRed + red, blocked, err
		}
		totalRed += red
		doc[field] = gov
	}
	return totalRed, false, nil
}

func (p *Proxy) scrubResponsePayload(ctx context.Context, opts broker.TextScrubOptions, doc map[string]any) (int, []string, bool, error) {
	totalRed := 0
	var allSig []string
	for _, field := range []string{"choices", "content", "output", "output_text"} {
		v, exists := doc[field]
		if !exists {
			continue
		}
		gov, red, sig, blocked, err := p.scrubValue(ctx, opts, v)
		totalRed += red
		allSig = append(allSig, sig...)
		if err != nil || blocked {
			return totalRed, allSig, blocked, err
		}
		doc[field] = gov
	}
	return totalRed, allSig, false, nil
}

func (p *Proxy) scrubValue(ctx context.Context, opts broker.TextScrubOptions, v any) (any, int, []string, bool, error) {
	switch val := v.(type) {
	case string:
		res, err := p.Scrub.ScrubText(ctx, opts, val)
		if err != nil {
			return nil, 0, nil, false, err
		}
		return res.Text, res.Redacted, res.Injection, res.Blocked, nil
	case map[string]any:
		out := make(map[string]any, len(val))
		totalRed := 0
		var allSig []string
		for k, item := range val {
			if k == "role" || k == "type" || k == "finish_reason" || k == "stop_reason" {
				out[k] = item
				continue
			}
			sub, red, sig, blocked, err := p.scrubValue(ctx, opts, item)
			totalRed += red
			allSig = append(allSig, sig...)
			if err != nil || blocked {
				return nil, totalRed, allSig, blocked, err
			}
			out[k] = sub
		}
		return out, totalRed, allSig, false, nil
	case []any:
		out := make([]any, len(val))
		totalRed := 0
		var allSig []string
		for i, item := range val {
			sub, red, sig, blocked, err := p.scrubValue(ctx, opts, item)
			totalRed += red
			allSig = append(allSig, sig...)
			if err != nil || blocked {
				return nil, totalRed, allSig, blocked, err
			}
			out[i] = sub
		}
		return out, totalRed, allSig, false, nil
	default:
		return v, 0, nil, false, nil
	}
}

// recordAudit counts the request and writes its audit record with a
// bounded timeout. A failed write is logged; callers releasing a response
// fail closed on it.
// recordAudit writes a best-effort record (denials, failures): a failed
// write is logged by writeAudit and does not change the answer.
func (p *Proxy) recordAudit(ctx context.Context, e llmAuditEntry) { _ = p.writeAudit(ctx, e) }

func (p *Proxy) writeAudit(ctx context.Context, e llmAuditEntry) error {
	mctx := context.WithoutCancel(ctx)
	llmRequestsTotal.Add(mctx, 1, metric.WithAttributes(
		attribute.String("model", e.model),
		attribute.String("provider", e.provider),
		attribute.String("outcome", e.outcome),
	))
	if e.usage.TotalTokens > 0 {
		llmTokensTotal.Add(mctx, int64(e.usage.TotalTokens), metric.WithAttributes(
			attribute.String("model", e.model),
			attribute.String("provider", e.provider),
		))
	}
	if p.Audit == nil {
		return nil
	}
	tool := "llm:" + e.model
	if e.provider != "" {
		tool = "llm:" + e.provider + ":" + e.model
	}
	reason := e.reason
	if e.redactions > 0 && reason == "" {
		reason = fmt.Sprintf("redactions=%d", e.redactions)
	}
	err := broker.WriteAudit(mctx, p.Audit, broker.AuditEvent{
		Time:            time.Now(),
		TraceID:         e.traceID,
		Principal:       e.principal.Subject,
		Agent:           e.principal.Agent,
		Tool:            tool,
		Decision:        string(e.decision),
		Reason:          reason,
		Result:          e.outcome,
		DownstreamMS:    e.ms,
		EstimatedTokens: e.usage.TotalTokens,
		Injection:       e.signals,
	})
	if err != nil {
		p.logger().Error("llm audit write failed", "trace_id", e.traceID, "err", err)
	}
	return err
}

func (p *Proxy) logger() *slog.Logger {
	if p.Logger != nil {
		return p.Logger
	}
	return slog.New(slog.DiscardHandler)
}

// Close releases idle provider connections.
func (p *Proxy) Close() {
	for _, prov := range p.router.providers {
		prov.client.CloseIdleConnections()
	}
}

func randomTraceID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, v)
}

func writeErr(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	})
}
