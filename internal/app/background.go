package app

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
)

// Background work: drift watching and sweeps, Lark card actions, and the
// admin resume of drift-paused servers.

// watchDrift pauses a server as soon as another replica reports drift on
// one of its current pins, and resumes it when any replica clears the marks. It reconnects when the subscription drops.
func (gw *Gateway) watchDrift(ctx context.Context) {
	for ctx.Err() == nil {
		err := gw.drift.Watch(ctx, func(mark broker.DriftMark) {
			source, ok := gw.rt().downstreams[mark.Upstream]
			if !ok {
				return
			}
			if mark.Tool == "" { // resumed by an operator on some replica
				if source.Paused() {
					source.SetPins(maps.Clone(source.Pins()))
					gw.logger.Warn("upstream resumed by another replica", "upstream", mark.Upstream)
				}
				return
			}
			if source.Pins()[mark.Tool] != mark.Expected || source.Paused() {
				return
			}
			source.PauseUpstream()
			gw.logger.Warn(
				"upstream paused after drift reported by another replica",
				"upstream",
				mark.Upstream,
				"tool",
				mark.Tool,
			)
		})
		if err != nil {
			gw.logger.Warn("drift subscription failed; retrying", "error", err)
			select {
			case <-ctx.Done():
			case <-time.After(shortTimeout):
			}
		}
	}
}

// ResumeUpstream clears the shared drift marks for a server and lets its
// tools be verified again: still-drifting tools pause again on next use.
func (gw *Gateway) ResumeUpstream(ctx context.Context, server string) error {
	source, ok := gw.rt().downstreams[server]
	if !ok {
		return fmt.Errorf("%w %q", broker.ErrUnknownUpstream, server)
	}
	if err := gw.drift.Clear(ctx, server); err != nil {
		return err
	}
	source.SetPins(maps.Clone(source.Pins()))
	gw.statusObs.requestRefresh()
	gw.logger.Warn("upstream resumed by an administrator", "upstream", server)
	return nil
}

// notifyPending signals a change to one of the console's pending queues.
// With replicas the signal goes through Redis, whose subscription
// (watchPending) feeds every replica's hub, this one included. It never
// blocks the write that caused it: it marks the kind dirty and wakes the
// single relay worker (relayPending), which coalesces bursts so a storm of
// writes becomes at most one announcement per kind per round.
func (gw *Gateway) notifyPending(kind controlplane.PendingKind) {
	if gw.events.hub == nil {
		return
	}
	if gw.store == nil || gw.store.Pending == nil {
		gw.events.hub.Publish(kind)
		if r := gw.manage.reconciler.Load(); kind == controlplane.PendingCapabilities && r != nil {
			r.TriggerRevisionCheck()
		}
		return
	}
	if i := slices.Index(controlplane.PendingKinds, kind); i >= 0 {
		gw.events.dirty.Or(1 << i)
	}
	select {
	case gw.events.wake <- struct{}{}:
	default: // a wake-up is already queued; it will see this bit
	}
}

// relayPending announces dirty pending kinds to the other replicas. It runs
// under goBackground, so Close waits for it; on shutdown it relays what is
// still dirty once more.
func (gw *Gateway) relayPending(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			gw.announceDirty(context.WithoutCancel(ctx))
			return
		case <-gw.events.wake:
			gw.announceDirty(ctx)
		}
	}
}

func (gw *Gateway) announceDirty(ctx context.Context) {
	dirty := gw.events.dirty.Swap(0)
	for i, kind := range controlplane.PendingKinds {
		if dirty&(1<<i) == 0 {
			continue
		}
		actx, cancel := context.WithTimeout(ctx, pendingAnnounceTimeout)
		err := gw.store.Pending.Announce(actx, kind)
		cancel()
		if err != nil {
			// If Redis refuses it, at least this replica's console hears it.
			gw.logger.Warn("pending change signal not relayed to other replicas", "kind", kind, "error", err)
			gw.events.hub.Publish(kind)
		}
	}
}

// pendingAnnounceTimeout bounds relaying one change signal.
const pendingAnnounceTimeout = 2 * time.Second

// watchPending feeds the local hub from the replicas' shared channel and
// resubscribes when the subscription drops.
func (gw *Gateway) watchPending(ctx context.Context) {
	for ctx.Err() == nil {
		err := gw.store.Pending.Watch(ctx, func(kind controlplane.PendingKind) {
			gw.events.hub.Publish(kind)
			switch kind {
			case controlplane.PendingCapabilities, controlplane.PendingUpstreams, controlplane.PendingGovernance, controlplane.PendingSync:
				if r := gw.manage.reconciler.Load(); r != nil {
					r.TriggerRevisionCheck()
				}
			default: // Plan and grant notifications need no revision refresh.
			}
		})
		if err != nil && ctx.Err() == nil {
			gw.logger.Warn("pending change subscription failed; retrying", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(shortTimeout):
		}
	}
}

func (gw *Gateway) startBackground(ctx context.Context) {
	ctx, gw.cancel = context.WithCancel(context.WithoutCancel(ctx))
	gw.bgMu.Lock()
	gw.bgctx = ctx
	for _, f := range gw.pending {
		gw.background.Go(func() { f(ctx) })
	}
	gw.pending = nil
	gw.bgMu.Unlock()
	run := func(f func(context.Context)) {
		gw.background.Go(func() { f(ctx) })
	}
	run(gw.runReconciler)
	run(gw.reportSyncStatus)
	run(gw.watchRevisions)
	run(func(ctx context.Context) {
		gw.Plane.WatchSignals(ctx, func() { gw.requestSync(controlplane.SyncSourceSignal) })
	})
	run(func(ctx context.Context) {
		gw.Plane.WatchFiles(ctx, gw.watchedFiles, []string{gw.loader.Directory, gw.loader.ShadowDir}, func() { gw.requestSync(controlplane.SourceFile) })
	})
	reconciler := approval.Reconciler{
		Store:    gw.Plans,
		Status:   gw.status,
		Interval: time.Duration(gw.effectiveConfig().Approval.ReconcileSeconds) * time.Second,
		Logger:   gw.logger,
	}
	run(reconciler.Run)
	run(gw.watchDrift)
	run(gw.runStatusObserver)
	if gw.store != nil && gw.store.Pending != nil {
		run(gw.watchPending)
		run(gw.relayPending)
	}
	if gw.Accounts != nil || gw.effectiveConfig().Approval.AutoExecute {
		run(gw.resumeApprovedPlans)
	}
	run(approval.Expirer{Store: gw.Plans, Interval: planExpirySweep, Logger: gw.logger}.Run)
	if gw.AuditLog != nil {
		run(gw.pruneAudit)
	}
	if gw.lark != nil {
		run(func(ctx context.Context) {
			if err := gw.lark.Listen(ctx, gw.larkApp); err != nil && ctx.Err() == nil {
				gw.logger.Error("lark card callbacks stopped", "error", err)
			}
		})
	}
}

// alertSink wraps the audit sink so it can live in an atomic.Value.
type alertSink struct{ audit.Sink }

// driftAlert records a pin mismatch found outside a call (list_changed
// notification or session discovery) as a warning and an audit event.
func (gw *Gateway) driftAlert(backend string) func(tool, expected, actual string) {
	return func(tool, expected, actual string) {
		if gw.logger != nil {
			gw.logger.Warn(
			"downstream tool paused after descriptor drift",
			"upstream",
			backend,
			"tool",
			tool,
			"expected",
			expected,
			"actual",
			actual,
		)
		}
		sink, _ := gw.alerts.Load().(alertSink)
		if sink.Sink == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
		defer cancel()
		event := audit.Event{
			Time:      time.Now().UTC(),
			TraceID:   uuid.NewV7().String(),
			Principal: "airlock",
			Agent:     "airlock",
			Tool:      backend + "/" + tool,
			Decision:  broker.DecisionDeny,
			Reason:    "descriptor_drift",
			Result:    broker.OutcomeSchemaPaused,
		}
		if err := sink.Write(ctx, event); err != nil {
			gw.logger.Warn("drift alert audit write failed", "upstream", backend, "tool", tool)
		}
	}
}

// auditRetention is how long the database keeps audit events.
func (gw *Gateway) auditRetention() time.Duration {
	days := gw.effectiveConfig().Audit.RetentionDays
	if days == 0 {
		days = 90
	}
	return time.Duration(days) * 24 * time.Hour
}

// pruneAudit deletes audit events past retention from the database.
func (gw *Gateway) pruneAudit(ctx context.Context) {
	ticker := time.NewTicker(auditPruneSweep)
	defer ticker.Stop()
	for {
		n, err := gw.AuditLog.Prune(ctx, time.Now().Add(-gw.auditRetention()))
		if err != nil && ctx.Err() == nil {
			gw.logger.Warn("audit retention sweep failed", "error", err)
		} else if n > 0 {
			gw.logger.Info("audit events past retention deleted", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// watchedFiles are the files the live configuration reads, so a reload that
// adds an asset or policy file is watched from then on.
func (gw *Gateway) watchedFiles() []string {
	if cfg := gw.rt().effectiveCfg; cfg != nil {
		return append(cfg.Files(), gw.loader.Files()...)
	}
	return gw.effectiveConfig().Files()
}

// goBackground runs f under the gateway's background context, so Close
// cancels and waits for it. Work submitted before startBackground waits for
// it; work submitted after Close is dropped.
func (gw *Gateway) goBackground(f func(context.Context)) {
	gw.bgMu.Lock()
	defer gw.bgMu.Unlock()
	if gw.bgctx == nil {
		gw.pending = append(gw.pending, f)
		return
	}
	if gw.bgctx.Err() != nil {
		return
	}
	ctx := gw.bgctx
	gw.background.Go(func() { f(ctx) })
}
