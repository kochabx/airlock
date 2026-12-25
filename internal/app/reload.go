package app

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/controlplane"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

func generationVersion(rt *runtime) (string, error) {
	var shadow string
	if rt.shadow != nil {
		shadow = rt.shadow.Version()
	}
	facts := []any{rt.effectiveCfg, rt.index.Version(), rt.policy.Version(), shadow, rt.assetDigest, revisionsOf(rt)}
	raw, err := json.Marshal(facts, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

func (gw *Gateway) securityFields(rt *runtime) map[string]any {
	return map[string]any{
		"policy.guardrails":               rt.policy.Guardrails(),
		"approval.defaultRequireApproval": rt.effectiveCfg.Approval.RequiresApprovalByDefault(),
	}
}

func (gw *Gateway) setupReloadTelemetry() error {
	meter := otel.Meter("airlock")
	last, err := meter.Int64ObservableGauge("airlock.config.reload.last_successful")
	if err != nil {
		return err
	}
	stamp, err := meter.Int64ObservableGauge("airlock.config.reload.last_success_timestamp")
	if err != nil {
		return err
	}
	info, err := meter.Int64ObservableGauge("airlock.config.generation.info")
	if err != nil {
		return err
	}
	total, err := meter.Int64Counter("airlock.config.reload.total")
	if err != nil {
		return err
	}
	security, err := meter.Int64Counter("airlock.config.security_changes.total")
	if err != nil {
		return err
	}
	for _, field := range controlplane.ConfigFields() {
		if field.Security {
			security.Add(context.Background(), 0, metric.WithAttributes(attribute.String("field", field.Path)))
		}
	}
	var successful atomic.Bool
	successful.Store(true)
	reg, err := meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		snapshot := gw.Plane.Current()
		var value int64
		if successful.Load() {
			value = 1
		}
		o.ObserveInt64(last, value)
		o.ObserveInt64(stamp, snapshot.Loaded.Unix())
		o.ObserveInt64(info, 1, metric.WithAttributes(attribute.String("version", snapshot.Version),
			attribute.String("policy_version", snapshot.Value.policy.Version())))
		return nil
	}, last, stamp, info)
	if err != nil {
		return err
	}
	gw.addStop(func() { _ = reg.Unregister() })
	gw.Plane.OnAttempt = func(ctx context.Context, attempt controlplane.Attempt[*runtime]) {
		result := "applied"
		if attempt.Err != nil {
			result = "failed"
			if _, ok := errors.AsType[*controlplane.ReloadError](attempt.Err); ok {
				result = "rejected"
			}
		}
		successful.Store(attempt.Err == nil)
		total.Add(ctx, 1, metric.WithAttributes(attribute.String("result", result), attribute.String("source", attempt.Source)))
		gw.auditReload(ctx, attempt, result, security)
	}
	return nil
}

func (gw *Gateway) auditReload(ctx context.Context, attempt controlplane.Attempt[*runtime], result string, security metric.Int64Counter) {
	active := attempt.Next
	eventName := audit.ConfigGenerationApplied
	if active == nil {
		active = attempt.Previous
		eventName = audit.ConfigGenerationRejected
	}
	revisions := attempt.Details.Revisions
	if revisions == nil {
		revisions = revisionsOf(active.Value)
	}
	files := make(map[string]map[string]string, len(attempt.FileHashes))
	for path, digest := range attempt.FileHashes {
		files[path] = map[string]string{"sha256": digest}
	}
	details := map[string]any{
		"version": active.Version, "previousVersion": attempt.Previous.Version, "source": attempt.Source,
		"revisions": revisions, "changes": attempt.Details.Changes,
		"overlayChanges": attempt.Details.OverlayChanges, "files": files,
	}
	message := ""
	if attempt.Err != nil {
		//nolint:contextcheck // The reload diagnostic is scrubbed locally.
		message = sanitizeStatusMessage(gw.scrubLine(attempt.Err.Error()))
	}
	event := audit.Event{
		Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: "airlock", Agent: "airlock",
		Tool: "config", Reason: eventName, Result: result, Error: message, PolicyVersion: active.Value.policy.Version(),
	}
	write := func(sink audit.Sink, event audit.Event, payload any) {
		raw, err := json.Marshal(payload, json.Deterministic(true))
		if err == nil {
			event.ConfigDetails = raw
			err = protocol.WriteAudit(ctx, sink, event)
		}
		if err != nil {
			gw.logger.Error("configuration audit write failed", "event", event.Reason, "error", err)
		}
	}
	write(gw.Audit, event, details)
	if attempt.Err != nil {
		return
	}
	for _, change := range attempt.Details.Changes {
		if !change.Security {
			continue
		}
		security.Add(ctx, 1, metric.WithAttributes(attribute.String("field", change.AuditField)))
		gw.logger.Warn("security configuration changed", "field", change.Path, "old", change.Old,
			"new", change.New, "direction", change.Direction(), "version", active.Version, "source", attempt.Source)
		event.Reason = audit.ConfigSecurityChanged
		alert, _ := gw.alerts.Load().(alertSink)
		write(alert.Sink, event, map[string]any{"change": change, "direction": change.Direction(),
			"version": active.Version, "source": attempt.Source})
	}
}
