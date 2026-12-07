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
