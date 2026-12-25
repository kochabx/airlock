package app

import (
	"context"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
)

type CapabilitySnapshot = manage.CapabilitySnapshot
type SnapshotTool = manage.SnapshotTool

// ExportSnapshot captures every active tool's contract fingerprint and governance spec.
func ExportSnapshot(ctx context.Context, store brokercp.CapabilityStore) (CapabilitySnapshot, error) {
	return manage.ExportSnapshot(ctx, store)
}

// ImportSnapshot validates and imports a catalog snapshot into store.
func ImportSnapshot(ctx context.Context, store brokercp.CapabilityStore, raw []byte, approve bool, actor string) (int, error) {
	return manage.ImportSnapshot(ctx, store, raw, approve, actor)
}
