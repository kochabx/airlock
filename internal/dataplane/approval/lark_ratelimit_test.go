package approval

import (
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker/plans"
)

// P0-11: approve clicks are budgeted per reviewer.
func TestLarkApproveAttemptsLimited(t *testing.T) {
	l := &Lark{}
	for i := range larkTOTPAttempts {
		if !l.allowAttempt(t.Context(), "alice") {
			t.Fatalf("attempt %d refused", i+1)
		}
	}
	if l.allowAttempt(t.Context(), "alice") {
		t.Fatal("attempt past the budget allowed")
	}
	if !l.allowAttempt(t.Context(), "bob") {
		t.Fatal("another reviewer shares alice's budget")
	}
}

// P0-11: plan fields cannot inject card markup.
func TestLarkCardEscapesFields(t *testing.T) {
	card := LarkCard(plans.Plan{ID: "x", Tool: "t<at id=all></at>", Impact: "**bold**", Owner: "o_o"})
	raw := card["body"].(map[string]any)["elements"].([]any)[0].(map[string]any)["content"].(string)
	if strings.Contains(raw, "<at") || strings.Contains(raw, "**bold**") {
		t.Fatalf("unescaped: %s", raw)
	}
}
