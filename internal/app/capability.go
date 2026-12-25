package app

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/dataplane/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/storage/sqlstore"
)

type capState struct {
	live        atomic.Pointer[runtime]
	discovering sync.Mutex
	autoApprove bool
}

// OpenCapabilities opens the durable catalog store for CLI commands.
func OpenCapabilities(ctx context.Context, cfg controlplane.Config) (*sqlstore.CapabilityStore, func() error, error) {
	if !cfg.Storage.Durable() {
		return nil, nil, errors.New("memory storage keeps no durable catalog")
	}
	db, err := OpenDB(ctx, cfg.Storage)
	if err != nil {
		return nil, nil, err
	}
	sealer, err := encryptionKey(cfg)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	var catSealer *sqlstore.Sealer
	if sealer != nil {
		catSealer, err = sealer.Derive("airlock:catalog:v1")
		if err != nil {
			_ = db.Close()
			return nil, nil, err
		}
	}
	store, err := sqlstore.OpenCapabilities(ctx, db, catSealer)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return store, db.Close, nil
}

func (gw *Gateway) scanTools(
	name string,
	source *connector.MCP,
) func(context.Context, func() ([]broker.Descriptor, error)) error {
	return func(ctx context.Context, read func() ([]broker.Descriptor, error)) error {
		rt := gw.caps.live.Load()
		if rt == nil || rt.downstreams[name] != source {
			_, err := read()
			return err
		}
		seq, err := gw.Capabilities.BeginScan(ctx, name)
		if err != nil {
			return err
		}
		tools, err := read()
		if err != nil {
			return err
		}
		gw.caps.discovering.Lock()
		defer gw.caps.discovering.Unlock()
		if gw.caps.live.Load() != rt {
			return nil
		}
		_, drifted, _, err := gw.Capabilities.CommitScan(ctx, name, seq, tools, manage.DescriptorSignals, gw.caps.autoApprove)
		if err != nil {
			return err
		}
		if drifted > 0 {
			gw.recordDrift(ctx, name, "downstream tool descriptor changed")
		}
		return nil
	}
}

func (gw *Gateway) published(rt *runtime) {
	if gw.Capabilities == nil {
		return
	}
	gw.caps.live.Store(rt)
	for _, source := range rt.downstreams {
		if source.Discover != nil {
			source.Rescan()
		}
	}
}

// SyncCapabilities probes all active downstreams and updates catalog discovery state.
func (gw *Gateway) SyncCapabilities(ctx context.Context) (added, drifted, approved int, err error) {
	if gw.Capabilities == nil {
		return 0, 0, 0, errors.New("catalog store is not configured")
	}
	rt := gw.rt()
	if rt == nil {
		return 0, 0, 0, nil
	}
	gw.caps.discovering.Lock()
	defer gw.caps.discovering.Unlock()
	for name, source := range rt.downstreams {
		a, d, ap, derr := manage.DiscoverUpstream(ctx, gw.Capabilities, name, source, gw.caps.autoApprove, gw.logger)
		if derr != nil {
			err = errors.Join(err, derr)
			continue
		}
		added += a
		drifted += d
		approved += ap
		if d > 0 {
			gw.recordDrift(ctx, name, "downstream tool descriptor changed")
		}
	}
	return added, drifted, approved, err
}

func (gw *Gateway) recordDrift(ctx context.Context, upstream, detail string) {
	if gw.drift == nil {
		return
	}
	_ = gw.drift.Report(ctx, broker.DriftMark{
		Upstream: upstream,
		Tool:     "*",
	})
	_ = detail
}

// SeedConfig imports a SeedDocument YAML/JSON into the durable stores.
func SeedConfig(ctx context.Context, cfg controlplane.Config, raw []byte, actor string) (int, error) {
	sealer, err := encryptionKey(cfg)
	if err != nil {
		return 0, err
	}
	stores, err := OpenStores(ctx, cfg.Storage, StoreOptions{Sealer: sealer})
	if err != nil {
		return 0, err
	}
	defer func() { _ = stores.Close() }()
	return manage.SeedImport(ctx, stores.Catalog, stores.Upstreams, raw, actor, cfg)
}
