package llm

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

type attemptInput struct {
	modelAlias, traceID string
	principal           broker.Principal
	payload             map[string]any
	scrubOpts           protocol.TextScrubOptions
	reqRedactions       int
	start               time.Time
	stream              bool
	actualTokens        *int
	estimatedInput      int
}

func (p *Proxy) handleCompletion(w http.ResponseWriter, r *http.Request, principal broker.Principal, traceID string) {
	r = r.WithContext(protocol.WithDLPFindings(r.Context()))
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	if err != nil || len(body) > maxRequestBytes {
		writeErr(w, http.StatusBadRequest, protocol.CodeInvalidRequest, "request body invalid or too large")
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

	//nolint:contextcheck // The callback captures the request context for audit.
	deny := func(status int, code, outcome, reason, message string) {
		p.recordAudit(r.Context(), llmAuditEntry{
			principal: principal, model: modelAlias, traceID: traceID,
			decision: broker.DecisionDeny, outcome: outcome, reason: reason,
		})
		writeErr(w, status, code, message)
	}

	candidates, _, ok := p.router.Candidates(modelAlias, principal)
	if !ok || len(candidates) == 0 {
		deny(http.StatusForbidden, protocol.CodeForbidden, broker.OutcomeRejected, "model_not_allowed",
			"model not found or not visible to principal")
		return
	}

	estInput := max(len(body)/4, 1)
	settleTokens, err := p.Quotas.ReserveTokens(r.Context(), principal, estInput)
	if err != nil {
		deny(http.StatusTooManyRequests, "token_quota_exceeded", broker.OutcomeRateLimited, err.Error(), err.Error())
		return
	}
	actualTokens := 0
	defer func() { settleTokens(actualTokens) }()

	if err := p.Quotas.CheckRPM(r.Context(), principal); err != nil {
		deny(http.StatusTooManyRequests, "rate_limit_exceeded", broker.OutcomeRateLimited, err.Error(), err.Error())
		return
	}

	if p.Policy == nil {
		writeErr(w, http.StatusServiceUnavailable, "policy_unavailable", "policy engine unavailable")
		return
	}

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
	dataSensitivity := strings.TrimSpace(r.Header.Get(protocol.HeaderDataSensitivity))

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

	streamRequested, _ := payload["stream"].(bool)
	start := time.Now()
	lastReason, lastProvider := "no_healthy_provider", ""
	lastStatus, lastDecision := http.StatusBadGateway, compliant[0].decision.Kind
	for i, att := range compliant {
		attemptPayload := payload
		if i+1 < len(compliant) {
			attemptPayload = protocol.CloneJSON(payload).(map[string]any)
		}
		if p.attempt(w, r, att, attemptInput{
			modelAlias: modelAlias, traceID: traceID, principal: principal, payload: attemptPayload,
			start: start, stream: streamRequested, actualTokens: &actualTokens, estimatedInput: estInput,
		}, &lastReason, &lastStatus) {
			return
		}
		lastProvider, lastDecision = att.provider.name, att.decision.Kind
		if i+1 < len(compliant) {
			recordFailoverMetric(r.Context(), modelAlias, att.provider.name)
		}
	}
	p.recordAudit(r.Context(), llmAuditEntry{
		principal: principal, model: modelAlias, provider: lastProvider, traceID: traceID,
		decision: lastDecision, outcome: broker.OutcomeDownstreamError,
		reason: lastReason, ms: time.Since(start).Milliseconds(),
	})
	if lastReason == broker.OutcomeCircuitOpen {
		writeErr(w, http.StatusServiceUnavailable, broker.OutcomeCircuitOpen, "all LLM providers unavailable")
		return
	}
	writeErr(w, lastStatus, "provider_unreachable", "all LLM providers failed")
}

func (p *Proxy) attempt(
	w http.ResponseWriter, r *http.Request, att targetAttempt, in attemptInput, lastReason *string, lastStatus *int,
) bool {
	health := broker.CallNeutral
	if prov := att.provider; prov.breaker != nil {
		ticket, err := prov.breaker.Allow()
		if err != nil {
			*lastReason = broker.OutcomeCircuitOpen
			return false
		}
		defer func() { prov.breaker.Done(ticket, health) }()
	}

	payload := in.payload
	in.scrubOpts = p.scrubOptionsFor(att.decision, in.principal)
	if p.Scrub != nil {
		var blocked bool
		var err error
		in.reqRedactions, blocked, err = p.scrubRequestPayload(r.Context(), in.scrubOpts, payload)
		if err != nil {
			writeErr(w, http.StatusBadGateway, "egress_error", "request governance failed")
			return true
		}
		if blocked {
			outcome, reason := protocol.EgressWithhold(r.Context())
			p.recordAudit(r.Context(), llmAuditEntry{
				principal: in.principal, model: in.modelAlias, provider: att.provider.name, traceID: in.traceID,
				decision: att.decision.Kind, outcome: outcome,
				reason: reason + "_input", redactions: in.reqRedactions,
			})
			writeErr(w, http.StatusForbidden, reason, "request withheld by egress")
			return true
		}
	}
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
	//nolint:contextcheck // Credential cleanup must survive request cancellation.
	defer func() { _ = release(context.WithoutCancel(r.Context())) }()

	if in.stream {
		if err := protocol.RecordForensics(p.Forensics, att.decision, in.traceID, map[string]any{
			"model": in.modelAlias, "provider": att.provider.name, "request": payload, "response": "stream",
		}); err != nil {
			*lastReason, *lastStatus = broker.ReasonForensicsUnavailable, http.StatusServiceUnavailable
			return false
		}
	}

	resp, err := att.provider.client.Do(downReq)
	if err != nil {
		if errors.Is(r.Context().Err(), context.Canceled) {
			health = broker.CallNeutral
			*lastReason, *lastStatus = "client_canceled", http.StatusBadGateway
			return true
		}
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
	if resp.StatusCode >= 400 {
		health = broker.CallHealthy
		p.forwardClientError(w, r, resp, att, in)
		return true
	}
	var healthy bool
	if in.stream && strings.Contains(resp.Header.Get(protocol.HeaderContentType), protocol.MediaTypeEventStream) {
		healthy = p.handleStreamResponse(w, r, resp, att, in)
	} else {
		healthy = p.handleJSONResponse(w, r, resp, att, in, payload)
	}
	if healthy {
		health = broker.CallHealthy
	} else {
		health = broker.CallFailed
	}
	return true
}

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
			ts, err := p.Scrub.NewTextScrubber(r.Context(), in.scrubOpts)
			if err != nil {
				p.recordAudit(r.Context(), entry)
				writeErr(w, resp.StatusCode, "provider_error", "upstream LLM provider rejected the request")
				return
			}
			gov, red, sig, blocked := scrubWith(ts, doc)
			if blocked {
				entry.outcome, entry.reason = protocol.EgressWithhold(r.Context())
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
				if res.Blocked {
					entry.outcome, entry.reason = protocol.EgressWithhold(r.Context())
				}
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

func (p *Proxy) handleStreamResponse(w http.ResponseWriter, r *http.Request, resp *http.Response, att targetAttempt, in attemptInput) bool {
	var scrubDoc func(context.Context, any) (any, int, []string, bool, error)
	if p.Scrub != nil {
		var ts protocol.TextScrubber
		scrubDoc = func(ctx context.Context, v any) (any, int, []string, bool, error) {
			if ts == nil {
				var err error
				ts, err = p.Scrub.NewTextScrubber(ctx, in.scrubOpts)
				if err != nil {
					return nil, 0, nil, false, err
				}
			}
			gov, red, sig, blocked := scrubWith(ts, v)
			return gov, red, sig, blocked, nil
		}
	}
	sum := forwardSSEStream(r.Context(), w, resp.Body, p.Scrub, in.scrubOpts, scrubDoc)
	*in.actualTokens = max(in.estimatedInput, sum.usage.TotalTokens)
	outcome := broker.OutcomeSuccess
	reason := ""
	switch {
	case sum.blocked:
		outcome, reason = sum.outcome, sum.reason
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
	return sum.readErr == nil
}

func (p *Proxy) handleJSONResponse(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	att targetAttempt,
	in attemptInput,
	payload map[string]any,
) bool {
	entry := llmAuditEntry{
		principal: in.principal, model: in.modelAlias, provider: att.provider.name, traceID: in.traceID,
		decision: att.decision.Kind, redactions: in.reqRedactions,
	}
	//nolint:contextcheck // The callback captures the request context for audit.
	fail := func(status int, code, reason, message string) {
		entry.outcome, entry.reason = broker.OutcomeDownstreamError, reason
		entry.ms = time.Since(in.start).Milliseconds()
		p.recordAudit(r.Context(), entry)
		writeErr(w, status, code, message)
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(respBody) > maxResponseBytes {
		fail(http.StatusBadGateway, "provider_error", "invalid_upstream_response", "invalid upstream response")
		return false
	}
	var respDoc map[string]any
	if err := json.Unmarshal(respBody, &respDoc); err != nil {
		fail(http.StatusBadGateway, "provider_error", "malformed_upstream_json", "malformed upstream JSON")
		return false
	}
	extractUsageFromFrame(respDoc, &entry.usage)
	*in.actualTokens = max(in.estimatedInput, entry.usage.TotalTokens)

	if p.Scrub != nil {
		red, signals, blocked, err := p.scrubResponsePayload(r.Context(), in.scrubOpts, respDoc)
		entry.redactions += red
		entry.signals = signals
		if err != nil {
			fail(http.StatusBadGateway, "egress_error", "egress_error", "response governance failed")
			return true
		}
		if blocked {
			entry.outcome, entry.reason = protocol.EgressWithhold(r.Context())
			entry.ms = time.Since(in.start).Milliseconds()
			p.recordAudit(r.Context(), entry)
			writeErr(w, http.StatusForbidden, entry.reason, "response withheld by egress")
			return true
		}
	}

	entry.outcome = broker.OutcomeSuccess
	entry.ms = time.Since(in.start).Milliseconds()
	err = protocol.RecordAndAudit(
		r.Context(),
		p.Audit,
		p.Forensics,
		att.decision,
		in.traceID,
		map[string]any{"model": in.modelAlias, "provider": att.provider.name, "request": payload, "response": respDoc},
		p.buildAuditEvent(r.Context(), entry),
	)
	if errors.Is(err, protocol.ErrForensicsUnavailable) {
		fail(http.StatusServiceUnavailable, broker.ReasonForensicsUnavailable, broker.ReasonForensicsUnavailable, "forensic record unavailable")
		return true
	}
	p.countMetrics(r.Context(), entry)
	if err != nil {
		p.logger().Error("llm audit write failed", "trace_id", in.traceID, "err", err)
		writeErr(w, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
		return true
	}
	protocol.WriteJSON(w, http.StatusOK, respDoc)
	return true
}

func recordFailoverMetric(ctx context.Context, model, provider string) {
	llmFailoversTotal.Add(context.WithoutCancel(ctx), 1, metric.WithAttributes(
		attribute.String("model", model),
		attribute.String("from_provider", provider),
	))
}
