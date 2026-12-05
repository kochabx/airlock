package app

import (
	"context"
	"fmt"
	"maps"
	"time"
	"uuid"

	"airlock/internal/approval"
	"airlock/internal/audit"
	"airlock/internal/broker"
	"airlock/internal/connector"
)

// Background work: drift watching and sweeps, Lark card actions, and the
// admin resume of drift-paused servers.

// watchDrift pauses a server as soon as another replica reports drift on
// one of its current pins. It reconnects when the subscription drops.
func (gw *Gateway) watchDrift(ctx context.Context) {
	for ctx.Err() == nil {
		err := gw.drift.Watch(ctx, func(mark connector.DriftMark) {
			source, ok := gw.rt().downstreams[mark.Upstream]
			if !ok || source.Pins()[mark.Tool] != mark.Expected || source.Paused() {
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
		return fmt.Errorf("unknown upstream %q", server)
	}
	if err := gw.drift.Clear(ctx, server); err != nil {
		return err
	}
	source.SetPins(maps.Clone(source.Pins()))
	gw.logger.Warn("upstream resumed by an administrator", "upstream", server)
	return nil
}

func (gw *Gateway) startBackground(ctx context.Context) {
	ctx, gw.cancel = context.WithCancel(context.WithoutCancel(ctx))
	gw.bgctx = ctx
	run := func(f func(context.Context)) {
		gw.background.Go(func() { f(ctx) })
	}
	run(gw.loader.Run)
	run(gw.Plane.WatchSignals)
	run(func(ctx context.Context) { gw.Plane.WatchFiles(ctx, gw.cfg.Files(), configPoll) })
	reconciler := approval.Reconciler{
		Store:    gw.Plans,
		Status:   gw.status,
		Interval: time.Duration(gw.cfg.Approval.ReconcileSeconds) * time.Second,
		Logger:   gw.logger,
	}
	run(reconciler.Run)
	run(gw.watchDrift)
	if gw.ToolReviews != nil {
		run(gw.watchExports)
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
