package llm

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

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
		dec, unhonored, err := protocol.EvaluatePolicy(ctx, p.Policy, call)
		if err != nil {
			lastDenyReason = "policy_error"
			continue
		}
		if dec.Kind != broker.DecisionAllow {
			lastDenyReason = dec.Reason()
			continue
		}
		if unhonored != "" {
			lastDenyReason = unhonored
			continue
		}
		compliant = append(compliant, targetAttempt{target: cand, provider: prov, decision: dec})
	}
	return compliant, lastDenyReason
}

func (p *Proxy) scrubOptionsFor(dec broker.Decision, principal broker.Principal) protocol.TextScrubOptions {
	return protocol.ScrubOptions(dec, p.cfg.DefaultRedactProfile, p.cfg.Pseudonymize, principal.SessionID)
}

func (p *Proxy) attachProviderAuth(
	ctx context.Context, req *http.Request, cfg ProviderConfig, principal broker.Principal,
) (func(context.Context) error, error) {
	noop := func(context.Context) error { return nil }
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
	tok := protocol.LeaseToken(lease)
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

func (p *Proxy) scrubRequestPayload(ctx context.Context, opts protocol.TextScrubOptions, doc map[string]any) (int, bool, error) {
	ts, err := p.Scrub.NewTextScrubber(ctx, opts)
	if err != nil {
		return 0, false, err
	}
	totalRed := 0
	for _, field := range []string{"messages", "input", "system", "prompt", "instructions", "tools", "functions"} {
		v, exists := doc[field]
		if !exists {
			continue
		}
		gov, red, _, blocked := scrubWith(ts, v)
		if blocked {
			return totalRed + red, blocked, nil
		}
		totalRed += red
		doc[field] = gov
	}
	return totalRed, false, nil
}

func (p *Proxy) scrubResponsePayload(ctx context.Context, opts protocol.TextScrubOptions, doc map[string]any) (int, []string, bool, error) {
	ts, err := p.Scrub.NewTextScrubber(ctx, opts)
	if err != nil {
		return 0, nil, false, err
	}
	totalRed := 0
	var allSig []string
	for _, field := range []string{"choices", "content", "output", "output_text"} {
		v, exists := doc[field]
		if !exists {
			continue
		}
		gov, red, sig, blocked := scrubWith(ts, v)
		totalRed += red
		allSig = append(allSig, sig...)
		if blocked {
			return totalRed, allSig, blocked, nil
		}
		doc[field] = gov
	}
	return totalRed, allSig, false, nil
}

func scrubWith(ts protocol.TextScrubber, v any) (any, int, []string, bool) {
	switch v.(type) {
	case map[string]any, []any:
		if structured, ok := ts.(protocol.ValueScrubber); ok {
			return structured.ScrubValue(v)
		}
	}

	switch val := v.(type) {
	case string:
		res := ts.Scrub(val)
		return res.Text, res.Redacted, res.Injection, res.Blocked
	case map[string]any:
		out := make(map[string]any, len(val))
		totalRed := 0
		var allSig []string
		for k, item := range val {
			if k == "role" || k == "type" || k == "finish_reason" || k == "stop_reason" {
				out[k] = item
				continue
			}
			sub, red, sig, blocked := scrubWith(ts, item)
			totalRed += red
			allSig = append(allSig, sig...)
			if blocked {
				return nil, totalRed, allSig, blocked
			}
			out[k] = sub
		}
		return out, totalRed, allSig, false
	case []any:
		out := make([]any, len(val))
		totalRed := 0
		var allSig []string
		for i, item := range val {
			sub, red, sig, blocked := scrubWith(ts, item)
			totalRed += red
			allSig = append(allSig, sig...)
			if blocked {
				return nil, totalRed, allSig, blocked
			}
			out[i] = sub
		}
		return out, totalRed, allSig, false
	default:
		return v, 0, nil, false
	}
}

func (p *Proxy) countMetrics(ctx context.Context, e llmAuditEntry) {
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
}

func (p *Proxy) buildAuditEvent(ctx context.Context, e llmAuditEntry) broker.AuditEvent {
	tool := "llm:" + e.model
	if e.provider != "" {
		tool = "llm:" + e.provider + ":" + e.model
	}
	reason := e.reason
	if e.redactions > 0 && reason == "" {
		reason = fmt.Sprintf("redactions=%d", e.redactions)
	}
	return broker.AuditEvent{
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
		DLPFindings:     protocol.DLPFindings(ctx),
	}
}

func (p *Proxy) recordAudit(ctx context.Context, e llmAuditEntry) {
	p.countMetrics(ctx, e)
	if p.Audit == nil {
		return
	}
	if err := protocol.WriteAudit(context.WithoutCancel(ctx), p.Audit, p.buildAuditEvent(ctx, e)); err != nil {
		p.logger().Error("llm audit write failed", "trace_id", e.traceID, "err", err)
	}
}
