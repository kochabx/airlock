package app

import (
	"context"

	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
)

// ImportConfigYAML imports a YAML/JSON configuration bundle into the durable
// control-plane stores using mode ("create-only" or "replace").
func ImportConfigYAML(ctx context.Context, cfg controlplane.Config, raw []byte, mode, actor string) (int, error) {
	sealer, err := encryptionKey(cfg)
	if err != nil {
		return 0, err
	}
	stores, err := OpenStores(ctx, cfg.Storage, StoreOptions{Sealer: sealer})
	if err != nil {
		return 0, err
	}
	defer func() { _ = stores.Close() }()
	svc := &manage.ExportsConfigService{
		Store:     stores.Exports,
		Upstreams: stores.Upstreams,
		Roles:     stores.Roles,
	}
	return svc.ImportYAML(ctx, raw, mode, actor)
}

// ExportConfigYAML exports the current durable upstreams and exports as YAML.
func ExportConfigYAML(ctx context.Context, cfg controlplane.Config) ([]byte, error) {
	sealer, err := encryptionKey(cfg)
	if err != nil {
		return nil, err
	}
	stores, err := OpenStores(ctx, cfg.Storage, StoreOptions{Sealer: sealer})
	if err != nil {
		return nil, err
	}
	defer func() { _ = stores.Close() }()
	svc := &manage.ExportsConfigService{
		Store:     stores.Exports,
		Upstreams: stores.Upstreams,
		Roles:     stores.Roles,
	}
	return svc.ExportYAML(ctx)
}
