package controlplane

import (
	"context"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
)

type syncSourceKey struct{}
type attemptKey struct{}

type SyncSourceSet uint8

const (
	SyncFile SyncSourceSet = 1 << iota
	SyncSignal
	SyncPolicyBundle
	SyncAdmin
	SyncDB
)

func SourceSet(source string) SyncSourceSet {
	switch source {
	case brokercp.SourceFile:
		return SyncFile
	case brokercp.SyncSourceSignal:
		return SyncSignal
	case brokercp.SyncSourcePolicyBundle:
		return SyncPolicyBundle
	case "", brokercp.SyncSourceAdmin:
		return SyncAdmin
	default:
		return SyncDB
	}
}

func WithSyncSource(ctx context.Context, source string) context.Context {
	return WithSyncSources(ctx, SourceSet(source))
}

func WithSyncSources(ctx context.Context, sources SyncSourceSet) context.Context {
	return context.WithValue(ctx, syncSourceKey{}, sources)
}

func SyncSources(ctx context.Context) SyncSourceSet {
	if sources, ok := ctx.Value(syncSourceKey{}).(SyncSourceSet); ok {
		return sources
	}
	return SyncAdmin
}

func SyncSource(ctx context.Context) string {
	sources := SyncSources(ctx)
	for _, source := range []string{
		brokercp.SourceFile, brokercp.SyncSourceSignal, brokercp.SyncSourcePolicyBundle,
		brokercp.SyncSourceAdmin, brokercp.SourceDB,
	} {
		if sources&SourceSet(source) != 0 {
			return source
		}
	}
	return brokercp.SourceDB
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
	return ctx.Value(bundleRefreshKey{}) == true || SyncSources(ctx)&(SyncSignal|SyncPolicyBundle) != 0
}
