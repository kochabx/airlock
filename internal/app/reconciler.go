package app

import (
	"context"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/audit"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
)

var (
	aggregateSync = manage.AggregateSync
	syncBackoff   = manage.SyncBackoff
)

func combineExportRevision(exportsRev, reviewRev string) string {
	switch {
	case exportsRev == "":
		return reviewRev
	case reviewRev == "":
		return exportsRev
	default:
		return exportsRev + "/" + reviewRev
	}
}

func revisionsOf(rt *runtime) brokercp.RevisionVector {
	return brokercp.RevisionVector{
		Upstreams:  rt.upstreamsRev,
		Exports:    combineExportRevision(rt.exportsRev, rt.revision),
		Governance: rt.governanceRev,
		Roles:      rt.rolesRev,
	}
}

func (gw *Gateway) initServices(cfg controlplane.Config) {
	var (
		upStore  brokercp.UpstreamStore
		expStore brokercp.ExportsStore
		govStore brokercp.GovernanceStore
		sealer   = gw.store.NotifySealer
	)
	if gw.store != nil {
		upStore = gw.store.Upstreams
		expStore = gw.store.Exports
		govStore = gw.store.Governance
	}
	gw.overlays = &manage.OverlayPipeline{
		Providers: []manage.OverlayProvider{
			&manage.UpstreamsOverlay{Store: upStore, Logger: gw.logger},
			&manage.ExportsOverlay{Store: expStore, Logger: gw.logger},
			&manage.GovernanceOverlay{Store: govStore, Logger: gw.logger},
			&manage.RolesOverlay{Store: gw.store.Roles, Logger: gw.logger},
		},
	}
	gw.rolesSvc = &manage.RolesService{
		Store:       gw.store.Roles,
		StaticRoles: func() map[string]controlplane.Role { return gw.currentStaticCfg().Roles },
		Targets: func() manage.Capabilities {
			rt := gw.rt()
			return manage.BuildCapabilities(rt.bindings(), rt.config)
		},
		Audit:       gw.Audit,
		RequestSync: func(reason string, kinds ...brokercp.PendingKind) { gw.requestSync(reason, kinds...) },
		Logger:      gw.logger,
	}
	gw.upstreamsSvc = &manage.UpstreamsService{
		Store:     upStore,
		Exports:   expStore,
		StaticCfg: gw.currentStaticCfg,
		BootCfg:   cfg,
		HasRunner: func() bool { return gw.runner != nil },
		Runner:    func() brokercp.RunnerClient { return gw.runner },
		WriteAudit: func(ctx context.Context, ev audit.Event) {
			if sink, ok := gw.alerts.Load().(alertSink); ok && sink.Sink != nil {
				_ = sink.Write(ctx, ev)
			}
		},
		RequestSync: func(reason string, kinds ...brokercp.PendingKind) { gw.requestSync(reason, kinds...) },
	}
	gw.govSvc = &manage.GovernanceService{
		Store:        govStore,
		NotifySealer: sealer,
		BootCfg:      cfg,
		StaticCfg:    gw.currentStaticCfg,
		LiveCfg: func() *controlplane.Config {
			if rt := gw.rt(); rt != nil {
				return rt.config
			}
			return nil
		},
		ScrubLine: gw.scrubLine,
		LarkNotifier: func() approval.Notifier {
			if gw.lark == nil {
				return nil
			}
			return gw.lark
		},
		NotifyClient: gw.notifyClient,
		RequestSync:  func(reason string, kinds ...brokercp.PendingKind) { gw.requestSync(reason, kinds...) },
	}
	gw.exportsSvc = &manage.ReviewService{
		Store:       gw.ToolReviews,
		HasTOTP:     func() bool { return gw.TOTP != nil },
		VerifyTOTP:  func(ctx context.Context, subject, code string) error { return gw.TOTP.Verify(ctx, subject, code) },
		LiveRules:   func() []controlplane.Rule { return gw.exports.config.Load().Rules },
		RequestSync: func(reason string, kinds ...brokercp.PendingKind) { gw.requestSync(reason, kinds...) },
		Logger:      gw.logger,
	}
	gw.exportsCfgSvc = &manage.ExportsConfigService{
		Store:     expStore,
		Reviews:   gw.ToolReviews,
		Upstreams: upStore,
		Roles:     gw.store.Roles,
		LiveCfg: func() *controlplane.Config {
			if rt := gw.rt(); rt != nil {
				return rt.config
			}
			return nil
		},
		RequestSync: func(reason string, kinds ...brokercp.PendingKind) { gw.requestSync(reason, kinds...) },
	}
}

func (gw *Gateway) initReconciler() {
	gw.reconciler = manage.NewReconciler(manage.ReconcilerDeps{
		Current: func() (string, brokercp.RevisionVector) {
			snap := gw.Plane.Current()
			return snap.Version, revisionsOf(snap.Value)
		},
		Sync: func(ctx context.Context) (string, brokercp.RevisionVector, error) {
			if err := gw.resolveUpstreamImages(ctx); err != nil {
				return "", brokercp.RevisionVector{}, err
			}
			snap, err := gw.Plane.Sync(ctx)
			if err != nil {
				return "", brokercp.RevisionVector{}, err
			}
			return snap.Version, revisionsOf(snap.Value), nil
		},
		DesiredRevisions: gw.desiredRevisions,
		SyncStore:        gw.store.SyncStatus,
		HasPendingRelay:  gw.store.Pending != nil,
		PublishSync:      func() { gw.pendingHub.Publish(brokercp.PendingSync) },
		NotifyPending:    gw.notifyPending,
		SanitizeError:    func(s string) string { return sanitizeStatusMessage(gw.scrubLine(s)) },
		Logger:           gw.logger,
	})
}

func (gw *Gateway) desiredRevisions(ctx context.Context) (brokercp.RevisionVector, error) {
	rev, err := gw.overlays.Revisions(ctx)
	if err != nil {
		return rev, err
	}
	if gw.ToolReviews != nil {
		reviewRev, err := gw.ToolReviews.Revision(ctx)
		if err != nil {
			return rev, err
		}
		rev.Exports = combineExportRevision(rev.Exports, reviewRev)
	}
	return rev, nil
}

func (gw *Gateway) requestSync(reason string, kinds ...brokercp.PendingKind) *manage.SyncAttempt {
	if gw.reconciler == nil {
		return nil
	}
	return gw.reconciler.RequestSync(reason, kinds...)
}

// WaitSync waits for the first attempt covering requests queued before this call.
func (gw *Gateway) WaitSync(ctx context.Context) error {
	if gw.reconciler == nil {
		return nil
	}
	return gw.reconciler.WaitSync(ctx, gw.bgctx.Done())
}

func (gw *Gateway) waitSync(ctx context.Context, attempt *manage.SyncAttempt) (string, error) {
	if gw.reconciler == nil {
		return "", nil
	}
	return gw.reconciler.WaitAttempt(ctx, gw.bgctx.Done(), attempt)
}

func (gw *Gateway) runReconciler(ctx context.Context)    { gw.reconciler.Run(ctx) }
func (gw *Gateway) watchRevisions(ctx context.Context)   { gw.reconciler.WatchRevisions(ctx) }
func (gw *Gateway) reportSyncStatus(ctx context.Context) { gw.reconciler.ReportStatus(ctx) }
func (gw *Gateway) removeSyncStatus() {
	if gw.reconciler != nil {
		gw.reconciler.RemoveStatus()
	}
}
func (gw *Gateway) syncStatus(ctx context.Context) brokercp.SyncStatus {
	return gw.reconciler.Status(ctx)
}
