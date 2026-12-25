package approval

import (
	"encoding/json/v2"
	"github.com/kochabx/airlock/internal/broker/plans"
	"unicode/utf8"
)

// maxSummaryBytes bounds the result summary plan_status returns.
const maxSummaryBytes = 1024

// ExecutionAdvice describes the next action the requester can take.
type ExecutionAdvice func(plans.Plan) bool

func (auto ExecutionAdvice) background(p plans.Plan) bool {
	return auto != nil && auto(p)
}

func (auto ExecutionAdvice) nextAction(p plans.Plan) string {
	switch p.State {
	case plans.Planned:
		if p.NeedsApproval {
			return "wait_for_approval"
		}
	case plans.Approved:
		if auto.background(p) {
			return "wait_for_result"
		}
	case plans.Executing:
		return "wait_for_result"
	default:
		return "done"
	}
	return "execute_plan"
}

// Status is what gateway.plan_status returns: the plan's state and a short
// summary of its stored result. The result was filtered by egress before it
// was stored, so the summary carries no secrets; arguments are not included.
func Status(p plans.Plan) map[string]any {
	out := map[string]any{
		"planId": p.ID, "state": string(p.State), "tool": p.Tool, "impact": p.Impact,
		"approvals": len(p.Approvals), "approvalsRequired": max(1, p.Quorum), "expires": p.Expires,
	}
	if p.BreakGlass {
		out["breakGlass"] = true
	}
	if p.ExecutionID != "" {
		out["executionId"] = p.ExecutionID
	}
	if summary := Summary(p.Result); summary != "" {
		out["summary"] = summary
	}
	return out
}

// Summary renders a stored result as at most maxSummaryBytes of text.
func Summary(result any) string {
	if result == nil {
		return ""
	}
	text, ok := result.(string)
	if !ok {
		raw, err := json.Marshal(result, json.Deterministic(true))
		if err != nil {
			return ""
		}
		text = string(raw)
	}
	if len(text) <= maxSummaryBytes {
		return text
	}
	cut := maxSummaryBytes
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "…"
}
