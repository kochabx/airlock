package a2a

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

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

func (g *Gateway) governRequest(
	w http.ResponseWriter,
	r *http.Request,
	req *RPCRequest,
	principal broker.Principal,
	target, traceID string,
	meta broker.BindingMeta,
	chain []string,
	loop, streaming, approvable bool,
) (broker.Decision, protocol.TextScrubOptions, bool) {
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
		return broker.Decision{}, protocol.TextScrubOptions{}, false
	}
	decision, unhonored, err := protocol.EvaluatePolicy(r.Context(), g.Policy, call)
	if err != nil {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: broker.DecisionDeny, outcome: broker.OutcomeRejected, reason: "policy_error",
		})
		writeRPCError(w, http.StatusForbidden, req.ID, -32000, "policy evaluation failed", nil)
		return broker.Decision{}, protocol.TextScrubOptions{}, false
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
		return broker.Decision{}, protocol.TextScrubOptions{}, false
	}
	if unhonored != "" {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: broker.DecisionDeny, outcome: broker.OutcomeRejected, reason: unhonored,
		})
		writeRPCError(w, http.StatusForbidden, req.ID, -32000, "denied: "+unhonored, map[string]any{"traceId": traceID})
		return broker.Decision{}, protocol.TextScrubOptions{}, false
	}
	if decision.Kind != broker.DecisionAllow && (decision.Kind != broker.DecisionRequireApproval || !approvable) {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeRejected, reason: "approval_unsupported_for_method",
		})
		writeRPCError(w, http.StatusForbidden, req.ID, -32000,
			"denied: "+req.Method+" cannot be approved", map[string]any{"traceId": traceID})
		return broker.Decision{}, protocol.TextScrubOptions{}, false
	}
	if decision.Kind == broker.DecisionRequireApproval {
		if g.Plans == nil {
			writeRPCError(w, http.StatusForbidden, req.ID, -32000, "approval required but plan desk unavailable", nil)
			return broker.Decision{}, protocol.TextScrubOptions{}, false
		}
		planID, err := g.Plans.CreatePlan(r.Context(), call, "")
		if err != nil {
			writeRPCError(w, http.StatusInternalServerError, req.ID, -32000, "failed to create approval plan", nil)
			return broker.Decision{}, protocol.TextScrubOptions{}, false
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
			_ = protocol.WriteSSEData(w, "", string(raw))
		} else {
			writeJSON(w, http.StatusOK, response)
		}
		return broker.Decision{}, protocol.TextScrubOptions{}, false
	}

	scrubOpts := protocol.ScrubOptions(decision, broker.RedactStandard, false, principal.SessionID)
	if g.Scrub != nil {
		if err := g.scrubParams(r.Context(), scrubOpts, req.Params); err != nil {
			g.recordAudit(r.Context(), a2aAuditEntry{
				principal: principal, target: target, traceID: traceID,
				decision: decision.Kind, outcome: broker.OutcomeInjectionWithheld, reason: "outgoing_blocked",
			})
			writeRPCError(w, http.StatusForbidden, req.ID, -32000, err.Error(), map[string]any{"traceId": traceID})
			return broker.Decision{}, protocol.TextScrubOptions{}, false
		}
	}
	return decision, scrubOpts, true
}

func (g *Gateway) scrubParams(ctx context.Context, opts protocol.TextScrubOptions, params map[string]any) error {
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

func (g *Gateway) scrubAny(ctx context.Context, opts protocol.TextScrubOptions, v any) (any, []string, bool, error) {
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

func (g *Gateway) countTask(ctx context.Context, target, outcome string) {
	mctx := context.WithoutCancel(ctx)
	a2aTasksTotal.Add(mctx, 1, metric.WithAttributes(
		attribute.String("agent", target),
		attribute.String("outcome", outcome),
	))
}

func (g *Gateway) recordAudit(ctx context.Context, e a2aAuditEntry) { _ = g.writeAudit(ctx, e) }

func (g *Gateway) writeAudit(ctx context.Context, e a2aAuditEntry) error {
	mctx := context.WithoutCancel(ctx)
	g.countTask(mctx, e.target, e.outcome)
	if g.Audit == nil {
		return nil
	}
	err := protocol.WriteAudit(mctx, g.Audit, broker.AuditEvent{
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
