package approval

import (
	"encoding/json/v2"
	"unicode/utf8"
)

// maxSummaryBytes bounds the result summary plan_status returns.
const maxSummaryBytes = 1024

// Status is what gateway.plan_status returns: the plan's state and a short
// summary of its stored result. The result was filtered by egress before it
// was stored, so the summary carries no secrets; arguments are not included.
func Status(p Plan) map[string]any {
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
