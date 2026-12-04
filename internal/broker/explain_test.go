package broker

import (
	"errors"
	"strings"
	"testing"
)

func TestExplain(t *testing.T) {
	for _, tc := range []struct {
		call      *Call
		err       error
		code      string
		retryable bool
	}{
		{&Call{}, Deny("rejected", "invalid_arguments", "tool arguments failed schema validation"), "schema_validation_failed", false},
		{&Call{Decision: Decision{Reasons: []string{"change_freeze"}}}, Reject("rejected", "request denied by policy"), "change_window_closed", true},
		{&Call{Decision: Decision{Reasons: []string{"namespace_not_allowed"}}}, Reject("rejected", "request denied by policy"), "namespace_not_allowed", false},
		{&Call{Decision: Decision{Reasons: []string{"prod_destructive_command"}}}, Reject("rejected", "request denied by policy"), "platform_guardrail", false},
		{&Call{Executing: true, Decision: Decision{Kind: DecisionRequireApproval}}, &Rejection{Outcome: OutcomeRejected, Message: MessagePlanNotAuthorized, Err: ErrAwaitingApproval}, "requires_approval", true},
		// The same text without the marker (policy denied an executing plan) is not "get approval".
		{&Call{Executing: true, Decision: Decision{Kind: DecisionRequireApproval}}, Reject(OutcomeRejected, MessagePlanNotAuthorized), "denied", false},
		{&Call{}, Deny("rate_limited", "quota_principal:alice", "rate limit exceeded"), "rate_limited", true},
		{&Call{}, &Rejection{Outcome: "circuit_open", Message: "downstream temporarily unavailable"}, "backend_unavailable", true},
		{&Call{}, &Rejection{Outcome: "launch_failed_or_unknown", Message: "execution failed or status unknown"}, "execution_status_unknown", false},
		{&Call{}, errors.New("dial tcp 10.0.0.1:443: refused"), "denied", false},
	} {
		e := Explain(tc.call, tc.err)
		if e.Code != tc.code || e.Retryable != tc.retryable {
			t.Errorf("%v: got %s/%v want %s/%v", tc.err, e.Code, e.Retryable, tc.code, tc.retryable)
		}
		for _, leak := range []string{"10.0.0.1", "prod_destructive_command", "quota_principal", "alice", "rego"} {
			if strings.Contains(e.Message+e.Hint+e.Code, leak) {
				t.Errorf("%v: explanation leaks %q: %+v", tc.err, leak, e)
			}
		}
	}
}
