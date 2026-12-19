package controlplane

import "context"

type syncSourceKey struct{}
type attemptKey struct{}

func WithSyncSource(ctx context.Context, source string) context.Context {
	return context.WithValue(ctx, syncSourceKey{}, source)
}

func SyncSource(ctx context.Context) string {
	source, _ := ctx.Value(syncSourceKey{}).(string)
	switch source {
	case "file", "signal", "policy-bundle", "admin":
		return source
	case "":
		return "admin"
	default:
		return "db"
	}
}

type AttemptDetails struct {
	Changes        []Change
	OverlayChanges []Change
	Revisions      any
}

type Attempt[T any] struct {
	Previous, Next *Snapshot[T]
	Source         string
	Details        AttemptDetails
	FileHashes     map[string]string
	Err            error
}

func BuildDetails(ctx context.Context) *AttemptDetails {
	details, _ := ctx.Value(attemptKey{}).(*AttemptDetails)
	if details == nil {
		return &AttemptDetails{}
	}
	return details
}

// WithBundleRefresh carries a shared administrator sync request through the
// reconciler, including when another source was coalesced with it.
func WithBundleRefresh(ctx context.Context) context.Context {
	return context.WithValue(ctx, bundleRefreshKey{}, true)
}

type bundleRefreshKey struct{}

func ShouldRefreshBundle(ctx context.Context) bool {
	source := SyncSource(ctx)
	return ctx.Value(bundleRefreshKey{}) == true || source == "signal" || source == "policy-bundle"
}
