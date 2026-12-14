package app

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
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
	gw.logger.Warn("upstream resumed by an administrator", "upstream", server)
	return nil
}

// notifyPending signals a change to one of the console's pending queues.
// With replicas the signal goes through Redis, whose subscription
// (watchPending) feeds every replica's hub, this one included. It never
// blocks the write that caused it: it marks the kind dirty and wakes the
// single relay worker (relayPending), which coalesces bursts so a storm of
// writes becomes at most one announcement per kind per round.
func (gw *Gateway) notifyPending(kind broker.PendingKind) {
	if gw.pendingHub == nil {
		return
	}
	if gw.store == nil || gw.store.Pending == nil {
		gw.pendingHub.Publish(kind)
		return
	}
	if i := slices.Index(broker.PendingKinds, kind); i >= 0 {
		gw.pendingDirty.Or(1 << i)
	}
	select {
	case gw.pendingWake <- struct{}{}:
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
		case <-gw.pendingWake:
			gw.announceDirty(ctx)
		}
	}
}

func (gw *Gateway) announceDirty(ctx context.Context) {
	dirty := gw.pendingDirty.Swap(0)
	for i, kind := range broker.PendingKinds {
		if dirty&(1<<i) == 0 {
			continue
		}
		actx, cancel := context.WithTimeout(ctx, pendingAnnounceTimeout)
		err := gw.store.Pending.Announce(actx, kind)
		cancel()
		if err != nil {
			// If Redis refuses it, at least this replica's console hears it.
			gw.logger.Warn("pending change signal not relayed to other replicas", "kind", kind, "error", err)
			gw.pendingHub.Publish(kind)
		}
	}
}

// pendingAnnounceTimeout bounds relaying one change signal.
const pendingAnnounceTimeout = 2 * time.Second

// Poll as a fallback when a replica misses a change notification.
const revisionPollInterval = 15 * time.Second

func (gw *Gateway) watchRevisions(ctx context.Context) {
	poll := time.NewTicker(revisionPollInterval)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			gw.reloadRevisions(ctx)
		}
	}
}

// reloadRevisions checks database revisions after a notification or poll.
// A successful reload publishes all revisions alongside the new runtime.
func (gw *Gateway) reloadRevisions(ctx context.Context) {
	changed := func(expected broker.PendingKind, read func(context.Context) (string, error), current func() string) bool {
		revision, err := read(ctx)
		if err != nil {
			gw.logger.Warn("read database revision failed", "kind", expected, "error", err)
			return false
		}
		return revision != current()
	}
	exportsChanged := gw.ToolReviews != nil &&
		changed(broker.PendingExports, gw.ToolReviews.Revision, func() string {
			revision, _ := gw.exports.revision.Load().(string)
			return revision
		})
	upstreamsChanged := gw.store != nil && gw.store.Upstreams != nil &&
		changed(broker.PendingUpstreams, gw.store.Upstreams.Revision, gw.currentUpstreamsRev)
	governanceChanged := gw.store != nil && gw.store.Governance != nil &&
		changed(broker.PendingGovernance, gw.store.Governance.Revision, gw.currentGovernanceRev)
	if governanceChanged {
		if err := gw.refreshNotifiers(ctx); err != nil {
			gw.logger.Warn("refresh after governance change failed", "error", err)
			return
		}
	}
	if exportsChanged || upstreamsChanged || governanceChanged {
		if _, err := gw.Plane.Reload(ctx); err != nil {
			gw.logger.Warn("reload after database revision failed", "error", err)
		}
	}
}

// watchPending feeds the local hub from the replicas' shared channel and
// resubscribes when the subscription drops.
func (gw *Gateway) watchPending(ctx context.Context) {
	for ctx.Err() == nil {
		err := gw.store.Pending.Watch(ctx, func(kind broker.PendingKind) {
			gw.pendingHub.Publish(kind)
			switch kind {
			case broker.PendingExports, broker.PendingUpstreams, broker.PendingGovernance:
				gw.reloadRevisions(ctx)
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
	run(gw.loader.Run)
	run(gw.Plane.WatchSignals)
	run(func(ctx context.Context) { gw.Plane.WatchFiles(ctx, gw.watchedFiles, configPoll) })
	reconciler := approval.Reconciler{
		Store:    gw.Plans,
		Status:   gw.status,
		Interval: time.Duration(gw.cfg.Approval.ReconcileSeconds) * time.Second,
		Logger:   gw.logger,
	}
	run(reconciler.Run)
	run(gw.watchDrift)
	if gw.store != nil && gw.store.Pending != nil {
		run(gw.watchPending)
		run(gw.relayPending)
	}
	if gw.ToolReviews != nil || (gw.store != nil && (gw.store.Upstreams != nil || gw.store.Governance != nil)) {
		run(gw.watchRevisions)
	}
	if gw.Accounts != nil || gw.cfg.Approval.AutoExecute {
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
			Decision:  string(broker.DecisionDeny),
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
	days := gw.cfg.Audit.RetentionDays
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
	if cfg := gw.rt().config; cfg != nil {
		return cfg.Files()
	}
	return gw.cfg.Files()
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
