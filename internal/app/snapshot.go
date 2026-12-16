package app

import (
	"context"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
)

const SnapshotKind = manage.SnapshotKind

type Snapshot = manage.Snapshot
type SnapshotEntry = manage.SnapshotEntry
type ImportMode = manage.ImportMode
type ImportLine = manage.ImportLine

const (
	ImportPlan    = manage.ImportPlan
	ImportPending = manage.ImportPending
	ImportApprove = manage.ImportApprove
)

// ExportSnapshot captures every approved descriptor.
func ExportSnapshot(ctx context.Context, store brokercp.ReviewStore) (Snapshot, error) {
	return manage.ExportSnapshot(ctx, store)
}

// ImportSnapshot applies a snapshot to store.
func ImportSnapshot(ctx context.Context, store brokercp.ReviewStore, snap Snapshot, rules []controlplane.Rule,
	mode ImportMode, reviewer string,
) ([]ImportLine, error) {
	return manage.ImportSnapshot(ctx, store, snap, rules, mode, reviewer)
}
