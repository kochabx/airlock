package protocol

import "context"

// Progress is one progress update of a long-running call, as in MCP
// notifications/progress.
type Progress struct {
	Progress float64
	Total    float64
	Message  string
}

type (
	progressSinkKey struct{}
	progressKey     struct{}
)

// WithProgressSink records where ingress delivers progress for this call.
// Connectors never read it: progress reaches them only after egress has
// sanitized it (see WithProgress).
func WithProgressSink(ctx context.Context, sink func(Progress)) context.Context {
	return context.WithValue(ctx, progressSinkKey{}, sink)
}

// ProgressSink returns the raw ingress sink, or nil.
func ProgressSink(ctx context.Context) func(Progress) {
	sink, _ := ctx.Value(progressSinkKey{}).(func(Progress))
	return sink
}

// WithProgress installs the sanitized progress callback connectors use.
func WithProgress(ctx context.Context, report func(Progress)) context.Context {
	return context.WithValue(ctx, progressKey{}, report)
}

// ProgressFrom returns the sanitized progress callback, or nil when the
// caller did not ask for progress.
func ProgressFrom(ctx context.Context) func(Progress) {
	report, _ := ctx.Value(progressKey{}).(func(Progress))
	return report
}
