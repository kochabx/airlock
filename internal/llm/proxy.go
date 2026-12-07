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
	"net/http"
	"strings"
	"time"

	"airlock/internal/broker"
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
	ticket   broker.BreakerTicket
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

	candidates, _, ok := p.router.Candidates(modelAlias, principal)
	if !ok || len(candidates) == 0 {
		p.recordAudit(r.Context(), llmAuditEntry{
			principal: principal, model: modelAlias, traceID: traceID,
			decision: broker.DecisionDeny, outcome: broker.OutcomeRejected, reason: "model_not_allowed",
		})
		writeErr(w, http.StatusForbidden, "forbidden", "model not found or not visible to principal")
		return
	}

	// Enforce RPM & pre-flight TPM quotas.
	if err := p.Quotas.CheckRPM(r.Context(), principal); err != nil {
		p.recordAudit(r.Context(), llmAuditEntry{
			principal: principal, model: modelAlias, traceID: traceID,
			decision: broker.DecisionDeny, outcome: broker.OutcomeRateLimited, reason: err.Error(),
		})
		writeErr(w, http.StatusTooManyRequests, "rate_limit_exceeded", err.Error())
		return
	}
	estInput := max(len(body)/4, 1)
	if err := p.Quotas.CheckTokens(r.Context(), principal, estInput); err != nil {
		p.recordAudit(r.Context(), llmAuditEntry{
			principal: principal, model: modelAlias, traceID: traceID,
			decision: broker.DecisionDeny, outcome: broker.OutcomeRateLimited, reason: err.Error(),
		})
		writeErr(w, http.StatusTooManyRequests, "token_quota_exceeded", err.Error())
		return
	}

	// Check session taint from HistoryStore.
	sessionTainted := false
	if p.History != nil && principal.SessionID != "" {
		if snap, err := p.History.Load(r.Context(), principal.SessionID); err == nil {
			sessionTainted = snap.Redacted || snap.Injection
		}
	}
	dataSensitivity := strings.TrimSpace(r.Header.Get(broker.HeaderDataSensitivity))

	if p.Policy == nil {
		writeErr(w, http.StatusServiceUnavailable, "policy_unavailable", "policy engine unavailable")
		return
	}

	compliant, lastDenyReason := p.selectCompliantTargets(
		r.Context(), modelAlias, principal, traceID, dataSensitivity, sessionTainted, candidates,
	)
	if len(compliant) == 0 {
		if lastDenyReason == "" {
			lastDenyReason = "no_healthy_provider"
		}
		status := http.StatusForbidden
		outcome := broker.OutcomeRejected
		if lastDenyReason == "circuit_open" || lastDenyReason == "no_healthy_provider" {
			status = http.StatusServiceUnavailable
			outcome = broker.OutcomeCircuitOpen
		}
		p.recordAudit(r.Context(), llmAuditEntry{
			principal: principal, model: modelAlias, traceID: traceID,
			decision: broker.DecisionDeny, outcome: outcome, reason: lastDenyReason,
		})
		writeErr(w, status, outcome, "request blocked: "+lastDenyReason)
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
			releaseBreakersNeutral(compliant)
			writeErr(w, http.StatusBadGateway, "egress_error", "request governance failed")
			return
		}
		if blocked {
			releaseBreakersNeutral(compliant)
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
	for i, att := range compliant {
		payload["model"] = att.target.Model
		reqBytes, err := json.Marshal(payload)
		if err != nil {
			releaseBreaker(att.provider, att.ticket, broker.CallNeutral)
			writeErr(w, http.StatusBadRequest, "marshal_error", "failed to encode request")
			return
		}

		downURL := strings.TrimRight(att.provider.cfg.BaseURL, "/") + r.URL.Path
		downReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, downURL, bytes.NewReader(reqBytes))
		if err != nil {
			releaseBreaker(att.provider, att.ticket, broker.CallNeutral)
			continue
		}
		downReq.Header.Set("Content-Type", "application/json")
		if err := p.attachProviderAuth(r.Context(), downReq, att.provider.cfg, principal); err != nil {
			releaseBreaker(att.provider, att.ticket, broker.CallNeutral)
			continue
		}

		resp, err := att.provider.client.Do(downReq)
		if err != nil {
			releaseBreaker(att.provider, att.ticket, broker.CallFailed)
			if i == len(compliant)-1 {
				p.recordAudit(r.Context(), llmAuditEntry{
					principal: principal, model: modelAlias, provider: att.provider.name, traceID: traceID,
					decision: att.decision.Kind, outcome: broker.OutcomeDownstreamError,
					reason: "provider_unreachable", ms: time.Since(start).Milliseconds(), redactions: reqRedactions,
				})
				writeErr(w, http.StatusBadGateway, "provider_unreachable", "all LLM providers failed")
				return
			}
			recordFailoverMetric(r.Context(), modelAlias, att.provider.name)
			continue
		}

		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			_ = resp.Body.Close()
			releaseBreaker(att.provider, att.ticket, broker.CallFailed)
			if i == len(compliant)-1 {
				p.recordAudit(r.Context(), llmAuditEntry{
					principal: principal, model: modelAlias, provider: att.provider.name, traceID: traceID,
					decision: att.decision.Kind, outcome: broker.OutcomeDownstreamError,
					reason: fmt.Sprintf("http_%d", resp.StatusCode), ms: time.Since(start).Milliseconds(),
					redactions: reqRedactions,
				})
				writeErr(w, resp.StatusCode, "provider_error", "upstream LLM provider error")
				return
			}
			recordFailoverMetric(r.Context(), modelAlias, att.provider.name)
			continue
		}

		releaseBreaker(att.provider, att.ticket, broker.CallHealthy)
		releaseBreakersNeutral(compliant[i+1:])

		if resp.StatusCode >= 400 {
			errBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
			_ = resp.Body.Close()
			p.recordAudit(r.Context(), llmAuditEntry{
				principal: principal, model: modelAlias, provider: att.provider.name, traceID: traceID,
				decision: att.decision.Kind, outcome: broker.OutcomeDownstreamError,
				reason: fmt.Sprintf("http_%d", resp.StatusCode), ms: time.Since(start).Milliseconds(),
				redactions: reqRedactions,
			})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(errBody)
			return
		}

		if streamRequested && strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
			p.handleStreamResponse(w, r, resp, att, modelAlias, traceID, principal, scrubOpts, reqRedactions, start)
			return
		}

		p.handleJSONResponse(w, r, resp, att, modelAlias, traceID, principal, payload, scrubOpts, reqRedactions, start)
		return
	}
}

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
		var ticket broker.BreakerTicket
		if prov.breaker != nil {
			ticket, err = prov.breaker.Allow()
			if err != nil {
				lastDenyReason = "circuit_open"
				continue
			}
		}
		compliant = append(compliant, targetAttempt{
			target: cand, provider: prov, ticket: ticket, decision: dec,
		})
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

func (p *Proxy) handleStreamResponse(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	att targetAttempt,
	modelAlias, traceID string,
	principal broker.Principal,
	scrubOpts broker.TextScrubOptions,
	reqRedactions int,
	start time.Time,
) {
	var ss broker.StreamScrubber
	if p.Scrub != nil {
		var err error
		ss, err = p.Scrub.NewStreamScrubber(r.Context(), scrubOpts)
		if err != nil {
			_ = resp.Body.Close()
			writeErr(w, http.StatusBadGateway, "egress_error", "stream scrubber unavailable")
			return
		}
	}
	sum := forwardSSEStream(w, resp.Body, att.provider.cfg.Kind, ss)
	_ = resp.Body.Close()
	p.Quotas.RecordTokens(r.Context(), principal, sum.usage.TotalTokens)
	outcome := broker.OutcomeSuccess
	reason := ""
	if sum.blocked {
		outcome = broker.OutcomeInjectionWithheld
		reason = "prompt_injection"
	}
	p.recordAudit(r.Context(), llmAuditEntry{
		principal: principal, model: modelAlias, provider: att.provider.name, traceID: traceID,
		decision: att.decision.Kind, outcome: outcome, reason: reason,
		ms: time.Since(start).Milliseconds(), usage: sum.usage,
		redactions: reqRedactions + sum.redactions, signals: sum.signals,
	})
}

func (p *Proxy) handleJSONResponse(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	att targetAttempt,
	modelAlias, traceID string,
	principal broker.Principal,
	payload map[string]any,
	scrubOpts broker.TextScrubOptions,
	reqRedactions int,
	start time.Time,
) {
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	_ = resp.Body.Close()
	if err != nil || len(respBody) > maxResponseBytes {
		writeErr(w, http.StatusBadGateway, "provider_error", "invalid upstream response")
		return
	}
	var respDoc map[string]any
	if err := json.Unmarshal(respBody, &respDoc); err != nil {
		writeErr(w, http.StatusBadGateway, "provider_error", "malformed upstream JSON")
		return
	}
	var usage tokenUsage
	extractUsageFromFrame(respDoc, &usage)
	p.Quotas.RecordTokens(r.Context(), principal, usage.TotalTokens)

	respRedactions := 0
	var signals []string
	if p.Scrub != nil {
		var blocked bool
		respRedactions, signals, blocked, err = p.scrubResponsePayload(r.Context(), scrubOpts, respDoc)
		if err != nil {
			writeErr(w, http.StatusBadGateway, "egress_error", "response governance failed")
			return
		}
		if blocked {
			p.recordAudit(r.Context(), llmAuditEntry{
				principal: principal, model: modelAlias, provider: att.provider.name, traceID: traceID,
				decision: att.decision.Kind, outcome: broker.OutcomeInjectionWithheld,
				reason: "prompt_injection", ms: time.Since(start).Milliseconds(),
				usage: usage, redactions: reqRedactions + respRedactions, signals: signals,
			})
			writeErr(w, http.StatusForbidden, "prompt_injection", "response withheld: prompt injection detected")
			return
		}
	}

	if att.decision.Obligations.RecordForensics && p.Forensics != nil {
		_ = p.Forensics.Record(traceID, map[string]any{
			"model":    modelAlias,
			"provider": att.provider.name,
			"request":  payload,
			"response": respDoc,
		})
	}

	p.recordAudit(r.Context(), llmAuditEntry{
		principal: principal, model: modelAlias, provider: att.provider.name, traceID: traceID,
		decision: att.decision.Kind, outcome: broker.OutcomeSuccess,
		ms: time.Since(start).Milliseconds(), usage: usage,
		redactions: reqRedactions + respRedactions, signals: signals,
	})
	writeJSON(w, http.StatusOK, respDoc)
}

func releaseBreaker(prov *providerState, ticket broker.BreakerTicket, health broker.CallHealth) {
	if prov.breaker != nil {
		prov.breaker.Done(ticket, health)
	}
}

func releaseBreakersNeutral(attempts []targetAttempt) {
	for _, a := range attempts {
		releaseBreaker(a.provider, a.ticket, broker.CallNeutral)
	}
}

func recordFailoverMetric(ctx context.Context, model, provider string) {
	llmFailoversTotal.Add(context.WithoutCancel(ctx), 1, metric.WithAttributes(
		attribute.String("model", model),
		attribute.String("from_provider", provider),
	))
}

func (p *Proxy) attachProviderAuth(ctx context.Context, req *http.Request, cfg ProviderConfig, principal broker.Principal) error {
	// Never forward agent credentials to downstream LLM providers.
	req.Header.Del("Authorization")
	if cfg.SecretRef == "" || p.Secrets == nil {
		return nil
	}
	lease, release, err := p.Secrets.Lease(ctx, principal, cfg.SecretRef)
	if err != nil {
		return err
	}
	defer func() { _ = release(context.WithoutCancel(ctx)) }()
	tok := lease.Values["value"]
	if tok == "" {
		tok = lease.Values["token"]
	}
	if tok == "" {
		return fmt.Errorf("empty credential lease for %s", cfg.SecretRef)
	}
	if cfg.Kind == KindAnthropic {
		req.Header.Set("x-api-key", tok)
		if req.Header.Get("anthropic-version") == "" {
			req.Header.Set("anthropic-version", "2023-06-01")
		}
	} else {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	return nil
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

func (p *Proxy) recordAudit(ctx context.Context, e llmAuditEntry) {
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
		return
	}
	tool := "llm:" + e.model
	if e.provider != "" {
		tool = "llm:" + e.provider + ":" + e.model
	}
	reason := e.reason
	if e.redactions > 0 && reason == "" {
		reason = fmt.Sprintf("redactions=%d", e.redactions)
	}
	_ = p.Audit.Write(mctx, broker.AuditEvent{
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
