package app

import (
	"context"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
)

var (
	aggregateSync = manage.AggregateSync
	syncBackoff   = manage.SyncBackoff
)

func revisionsOf(rt *runtime) brokercp.RevisionVector { return rt.revisions }

func (gw *Gateway) initServices() {
	var (
		upStore  brokercp.UpstreamStore
		catStore brokercp.CapabilityStore
		govStore brokercp.GovernanceStore
		sealer   = gw.store.NotifySealer
	)
	if gw.store != nil {
		upStore = gw.store.Upstreams
		catStore = gw.store.Catalog
		govStore = gw.store.Governance
	}
	gw.manage.overlays = &manage.OverlayPipeline{
		Providers: []manage.OverlayProvider{
			&manage.UpstreamsOverlay{Store: upStore, Logger: gw.logger},
			&manage.GovernanceOverlay{Store: govStore, Logger: gw.logger},
			&manage.RolesOverlay{Store: gw.store.Roles, Logger: gw.logger},
		},
	}
	gw.manage.rolesSvc = &manage.RolesService{
		Store:       gw.store.Roles,
		StaticRoles: func() map[string]controlplane.Role { return gw.currentStaticCfg().Roles },
		Targets: func() manage.Capabilities {
			rt := gw.rt()
			return manage.BuildCapabilities(rt.bindings(), rt.effectiveCfg)
		},
		Audit:       gw.Audit,
		RequestSync: func(reason string, kinds ...brokercp.PendingKind) { gw.requestSync(reason, kinds...) },
		Logger:      gw.logger,
	}
	gw.manage.upstreamsSvc = &manage.UpstreamsService{
		Store:     upStore,
		Catalog:   catStore,
		StaticCfg: gw.currentStaticCfg,
		LiveCfg:   gw.effectiveConfig,
		HasRunner: func() bool { return gw.runner != nil },
		Runner:    func() brokercp.RunnerClient { return gw.runner },
		WriteAudit: func(ctx context.Context, ev audit.Event) {
			if sink, ok := gw.alerts.Load().(alertSink); ok && sink.Sink != nil {
				_ = sink.Write(ctx, ev)
			}
		},
		RequestSync: func(reason string, kinds ...brokercp.PendingKind) { gw.requestSync(reason, kinds...) },
	}
	gw.manage.govSvc = &manage.GovernanceService{
		Store:        govStore,
		Catalog:      catStore,
		NotifySealer: sealer,
		StaticCfg:    gw.currentStaticCfg,
		LiveCfg: func() *controlplane.Config {
			if rt := gw.rt(); rt != nil {
				return rt.effectiveCfg
			}
			return nil
		},
		LarkNotifier: func() approval.Notifier {
			if gw.lark == nil {
				return nil
			}
			return gw.lark
		},
		NotifyClient: gw.notifyClient,
		RequestSync:  func(reason string, kinds ...brokercp.PendingKind) { gw.requestSync(reason, kinds...) },
	}
	gw.manage.capSvc = &manage.CapabilitiesService{
		Store:     catStore,
		Upstreams: upStore,
		Roles:     gw.store.Roles,
		LiveCfg: func() *controlplane.Config {
			if rt := gw.rt(); rt != nil {
				return rt.effectiveCfg
			}
			return nil
		},
		WriteAudit: func(ctx context.Context, ev audit.Event) {
			if sink, ok := gw.alerts.Load().(alertSink); ok && sink.Sink != nil {
				_ = sink.Write(ctx, ev)
			}
		},
		RequestSync: func(reason string, kinds ...brokercp.PendingKind) { gw.requestSync(reason, kinds...) },
	}
}

func (gw *Gateway) initReconciler() {
	gw.manage.reconciler.Store(manage.NewReconciler(manage.ReconcilerDeps{
		Current: func() (string, brokercp.RevisionVector) {
			snap := gw.Plane.Current()
			return snap.Version, revisionsOf(snap.Value)
		},
		Sync: func(ctx context.Context) (string, brokercp.RevisionVector, error) {
			snap, err := gw.Plane.Sync(ctx)
			if err != nil {
				return "", brokercp.RevisionVector{}, err
			}
			return snap.Version, revisionsOf(snap.Value), nil
		},
		DesiredRevisions: gw.desiredRevisions,
		SyncStore:        gw.store.SyncStatus,
		HasPendingRelay:  gw.store.Pending != nil,
		PublishSync:      func() { gw.events.hub.Publish(brokercp.PendingSync) },
		NotifyPending:    gw.notifyPending,
		SanitizeError:    func(s string) string { return sanitizeStatusMessage(gw.scrubLine(s)) },
		Logger:           gw.logger,
	}))
}

func (gw *Gateway) desiredRevisions(ctx context.Context) (brokercp.RevisionVector, error) {
	rev, err := gw.manage.overlays.Revisions(ctx)
	if err != nil {
		return rev, err
	}
	if gw.Capabilities != nil {
		catRev, err := gw.Capabilities.Revision(ctx)
		if err != nil {
			return rev, err
		}
		if catRev != "" {
			rev[brokercp.DomainCapabilities] = catRev
		}
	}
	if gw.loader != nil {
		if bundle := gw.loader.Revision(); bundle != "" {
			rev["bundle"] = bundle
		}
	}
	return rev, nil
}

func (gw *Gateway) requestSync(reason string, kinds ...brokercp.PendingKind) *manage.SyncAttempt {
	reconciler := gw.manage.reconciler.Load()
	if reconciler == nil {
		return nil
	}
	return reconciler.RequestSync(reason, kinds...)
}

// WaitSync waits for the first attempt covering requests queued before this call.
func (gw *Gateway) WaitSync(ctx context.Context) error {
	reconciler := gw.manage.reconciler.Load()
	if reconciler == nil || gw.bgctx == nil {
		return nil
	}
	return reconciler.WaitSync(ctx, gw.bgctx.Done())
}

func (gw *Gateway) waitSync(ctx context.Context, attempt *manage.SyncAttempt) (string, error) {
	reconciler := gw.manage.reconciler.Load()
	if reconciler == nil || gw.bgctx == nil {
		return "", nil
	}
	return reconciler.WaitAttempt(ctx, gw.bgctx.Done(), attempt)
}

func (gw *Gateway) runReconciler(ctx context.Context)    { gw.manage.reconciler.Load().Run(ctx) }
func (gw *Gateway) watchRevisions(ctx context.Context)   { gw.manage.reconciler.Load().WatchRevisions(ctx) }
func (gw *Gateway) reportSyncStatus(ctx context.Context) { gw.manage.reconciler.Load().ReportStatus(ctx) }
func (gw *Gateway) removeSyncStatus() {
	if r := gw.manage.reconciler.Load(); r != nil {
		r.RemoveStatus()
	}
}
func (gw *Gateway) syncStatus(ctx context.Context) brokercp.SyncStatus {
	return gw.manage.reconciler.Load().Status(ctx)
}
