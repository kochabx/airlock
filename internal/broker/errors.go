package broker

import "errors"

// Audit outcomes: the result column of every audit event. They are part of
// the audit contract (queries, alerts, the console), so they never change.
const (
	OutcomeSuccess            = "success"
	OutcomeError              = "error"
	OutcomeRejected           = "rejected"
	OutcomeRateLimited        = "rate_limited"
	OutcomeLoopBlocked        = "loop_blocked"
	OutcomePlanned            = "planned"
	OutcomeAlreadySubmitted   = "already_submitted"
	OutcomeLaunchUnknown      = "launch_failed_or_unknown"
	OutcomeDownstreamError    = "downstream_error"
	OutcomeSchemaPaused       = "schema_paused"
	OutcomeCircuitOpen        = "circuit_open"
	OutcomeInjectionWithheld  = "injection_withheld"
	OutcomeDLPWithheld        = "dlp_withheld"
	OutcomeHookRejected       = "hook_rejected"
	OutcomeAuditFailed        = "audit_failed"
	OutcomeReviewIntent       = "review_intent"
	OutcomeRevoked            = "revoked"
	OutcomeRoleCreated        = "role.create"
	OutcomeRoleUpdated        = "role.update"
	OutcomeRoleDeleted        = "role.delete"
	OutcomeUpstreamCreated    = "upstream.create"
	OutcomeUpstreamUpdated    = "upstream.update"
	OutcomeUpstreamDeleted    = "upstream.delete"
	OutcomeUpstreamRolledBack = "upstream.rollback"
	OutcomeUpstreamUpgraded   = "upstream.upgrade"
)

// Rejection stops a call. Message is safe to return to the agent; Outcome and
// Reason are recorded in the audit trail.
type Rejection struct {
	Outcome string
	Reason  string
	Message string
	// Detail is a downstream tool's own error text. It is untrusted output:
	// the caller sees it only after egress has scrubbed it into Message.
	Detail string
	Err    error
}

func (r *Rejection) Error() string { return r.Message }
func (r *Rejection) Unwrap() error { return r.Err }

// Reject builds a rejection that keeps the reason another layer already recorded.
func Reject(outcome, message string) *Rejection {
	return &Rejection{Outcome: outcome, Message: message}
}

// Deny builds a rejection with an explicit audit reason.
func Deny(outcome, reason, message string) *Rejection {
	return &Rejection{Outcome: outcome, Reason: reason, Message: message}
}

// Outcome returns the audit result for a finished call.
func Outcome(result *Result, err error) string {
	if err != nil {
		var rejection *Rejection
		if errors.As(err, &rejection) && rejection.Outcome != "" {
			return rejection.Outcome
		}
		return OutcomeError
	}
	if result != nil && result.Outcome != "" {
		return result.Outcome
	}
	return OutcomeSuccess
}

// PublicMessage returns the error text that may be shown to the agent.
func PublicMessage(err error) string {
	if rejection, ok := errors.AsType[*Rejection](err); ok {
		return rejection.Message
	}
	return "internal gateway error"
}
