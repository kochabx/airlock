package broker

import "errors"

// Rejection stops a call. Message is safe to return to the agent; Outcome and
// Reason are recorded in the audit trail.
type Rejection struct {
	Outcome string
	Reason  string
	Message string
	Err     error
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
		return "error"
	}
	if result != nil && result.Outcome != "" {
		return result.Outcome
	}
	return "success"
}

// PublicMessage returns the error text that may be shown to the agent.
func PublicMessage(err error) string {
	if rejection, ok := errors.AsType[*Rejection](err); ok {
		return rejection.Message
	}
	return "internal gateway error"
}
