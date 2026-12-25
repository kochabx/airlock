package manage

import (
	"context"
	"encoding/json/v2"
	"log/slog"
	"slices"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/dataplane/egress"
)

// DescriptorSource lists downstream MCP tool descriptors for one upstream.
type DescriptorSource interface {
	ListDescriptors(ctx context.Context) ([]broker.Descriptor, error)
}

// DescriptorSignals scans a downstream descriptor for prompt-injection patterns.
func DescriptorSignals(d broker.Descriptor) []string {
	var found []string
	check := func(s string) {
		if s == "" {
			return
		}
		for _, sig := range egress.DetectInjection(s) {
			if !slices.Contains(found, sig) {
				found = append(found, sig)
			}
		}
	}
	check(d.Description)
	if len(d.InputSchema) > 0 {
		if raw, err := json.Marshal(d.InputSchema); err == nil {
			check(string(raw))
		}
	}
	if len(d.OutputSchema) > 0 {
		if raw, err := json.Marshal(d.OutputSchema); err == nil {
			check(string(raw))
		}
	}
	return found
}

// DiscoverUpstream probes source for its current tool descriptors and records
// them in store. When autoApprove is true (development memory mode), new or
// changed descriptors are immediately activated.
func DiscoverUpstream(
	ctx context.Context,
	store brokercp.CapabilityStore,
	upstream string,
	source DescriptorSource,
	autoApprove bool,
	logger *slog.Logger,
) (added, drifted, approved int, err error) {
	if store == nil || source == nil {
		return 0, 0, 0, nil
	}
	seq, err := store.BeginScan(ctx, upstream)
	if err != nil {
		return 0, 0, 0, err
	}
	tools, err := source.ListDescriptors(ctx)
	if err != nil {
		return 0, 0, 0, err
	}
	added, drifted, approved, err = store.CommitScan(ctx, upstream, seq, tools, DescriptorSignals, autoApprove)
	if err != nil {
		return 0, 0, 0, err
	}
	if logger != nil && (added > 0 || drifted > 0 || approved > 0) {
		logger.Info("catalog discovery updated",
			"upstream", upstream, "added", added, "drifted", drifted, "approved", approved)
	}
	return added, drifted, approved, nil
}
