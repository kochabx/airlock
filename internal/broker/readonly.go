package broker

import "context"

type readOnlyContextKey struct{}

func WithReadOnlyExecution(ctx context.Context) context.Context {
	return context.WithValue(ctx, readOnlyContextKey{}, true)
}
func ReadOnlyExecutionGuard(next Handler) Handler {
	return func(ctx context.Context, call *Call) (*Result, error) {
		if ctx.Value(readOnlyContextKey{}) == true && call.Binding.Access != AccessRead {
			return nil, Deny(OutcomeRejected, "composite_requires_read", "composite steps must remain read-only")
		}
		return next(ctx, call)
	}
}

type readResultKey struct{}
type readResultOverride struct {
	Name   string
	Result *Result
}

// WithReadResult permits policy-checked artifact reads to avoid a downstream call.
func WithReadResult(ctx context.Context, name string, result *Result) context.Context {
	return context.WithValue(ctx, readResultKey{}, readResultOverride{Name: name, Result: result})
}
func ReadResult(ctx context.Context, call *Call) (*Result, bool) {
	value, ok := ctx.Value(readResultKey{}).(readResultOverride)
	return value.Result, ok && value.Name == call.Name && call.Binding.Access == AccessRead
}
