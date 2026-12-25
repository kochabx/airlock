package manage

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
)

const bootstrapSeedMetaKey = "bootstrap_seeded"

// SeedImport imports a SeedDocument once into an empty durable catalog/upstream store.
func SeedImport(
	ctx context.Context,
	store brokercp.CapabilityStore,
	upstreams brokercp.UpstreamStore,
	raw []byte,
	actor string,
	liveCfg controlplane.Config,
) (int, error) {
	if store == nil {
		return 0, brokercp.ErrCapabilityDisabled
	}
	var doc controlplane.SeedDocument
	if err := controlplane.Decode(raw, &doc); err != nil {
		return 0, fmt.Errorf("%w: %w", brokercp.ErrToolInvalid, err)
	}
	applied := 0
	if upstreams != nil {
		for name, u := range doc.Upstreams {
			if err := controlplane.ValidateDynamicUpstream(liveCfg, name, &u); err != nil {
				return applied, fmt.Errorf("%w: upstream %s: %w", brokercp.ErrToolInvalid, name, err)
			}
			uJSON, err := MarshalDynamicUpstream(u)
			if err != nil {
				return applied, err
			}
			if _, err := upstreams.Get(ctx, name); errors.Is(err, brokercp.ErrUpstreamNotFound) {
				if _, err := upstreams.Create(ctx, brokercp.UpstreamRecord{
					Name:        name,
					Enabled:     true,
					ImageDigest: u.PinnedDigest,
					Upstream:    uJSON,
				}, nil, actor, 0); err != nil {
					return applied, err
				}
				applied++
			} else if err != nil {
				return applied, err
			}
		}
	}
	for _, t := range doc.Tools {
		if err := ValidateToolSpec(t.ToolSpec, false); err != nil {
			return applied, err
		}
		if _, err := store.UpsertToolSpec(ctx, t.Upstream, t.Downstream, t.ExposedName, t.ToolSpec, actor, 0); err != nil {
			return applied, err
		}
		applied++
	}
	for _, v := range doc.Variants {
		enabled := true
		if v.Enabled != nil {
			enabled = *v.Enabled
		}
		if _, err := store.PutVariant(ctx, brokercp.ToolVariant{
			Name:       v.Name,
			Upstream:   v.Upstream,
			Downstream: v.Downstream,
			Enabled:    enabled,
			Spec:       v.VariantSpec,
		}, actor, 0); err != nil {
			return applied, err
		}
		applied++
	}
	for _, r := range doc.Resources {
		if _, err := store.PutResource(ctx, brokercp.ResourceRecord{
			Name:     r.Name,
			Upstream: r.Upstream,
			Enabled:  true,
			Spec:     r,
		}, actor, 0); err != nil {
			return applied, err
		}
		applied++
	}
	for _, p := range doc.Prompts {
		if _, err := store.PutPrompt(ctx, brokercp.PromptRecord{
			Name:     p.Name,
			Upstream: p.Upstream,
			Enabled:  true,
			Spec:     p,
		}, actor, 0); err != nil {
			return applied, err
		}
		applied++
	}
	return applied, nil
}

// SeedOnce imports raw only if bootstrap_seeded has not yet been recorded.
func SeedOnce(
	ctx context.Context,
	store brokercp.CapabilityStore,
	upstreams brokercp.UpstreamStore,
	raw []byte,
	actor string,
	liveCfg controlplane.Config,
) (bool, int, error) {
	if store == nil {
		return false, 0, brokercp.ErrCapabilityDisabled
	}
	if _, seen, err := store.GetMeta(ctx, bootstrapSeedMetaKey); err != nil {
		return false, 0, err
	} else if seen {
		return false, 0, nil
	}
	n, err := SeedImport(ctx, store, upstreams, raw, actor, liveCfg)
	if err != nil {
		return false, 0, err
	}
	if _, err := store.SetMetaOnce(ctx, bootstrapSeedMetaKey, "1"); err != nil {
		return false, n, err
	}
	return true, n, nil
}

// SnapshotTool captures one active tool's contract fingerprint and governance spec.
type SnapshotTool struct {
	Upstream   string              `json:"upstream"`
	Downstream string              `json:"downstream"`
	SHA256     string              `json:"sha256"`
	Descriptor broker.Descriptor   `json:"descriptor"`
	Spec       brokercp.ToolSpec   `json:"spec"`
}

// CapabilitySnapshot is a portable, integrity-checked export of approved tools,
// variants, resources, and prompts.
type CapabilitySnapshot struct {
	Version   int                         `json:"version"`
	Exported  time.Time                   `json:"exported"`
	Tools     []SnapshotTool              `json:"tools"`
	Variants  []brokercp.ToolVariant      `json:"variants,omitempty"`
	Resources []brokercp.ResourceRecord   `json:"resources,omitempty"`
	Prompts   []brokercp.PromptRecord     `json:"prompts,omitempty"`
}

// ExportSnapshot exports all active tools and enabled variants/resources/prompts.
func ExportSnapshot(ctx context.Context, store brokercp.CapabilityStore) (CapabilitySnapshot, error) {
	if store == nil {
		return CapabilitySnapshot{}, brokercp.ErrCapabilityDisabled
	}
	tools, err := store.ListTools(ctx, "", brokercp.ToolActive)
	if err != nil {
		return CapabilitySnapshot{}, err
	}
	variants, err := store.ListVariants(ctx, "", "")
	if err != nil {
		return CapabilitySnapshot{}, err
	}
	resources, err := store.ListResources(ctx)
	if err != nil {
		return CapabilitySnapshot{}, err
	}
	prompts, err := store.ListPrompts(ctx)
	if err != nil {
		return CapabilitySnapshot{}, err
	}
	snap := CapabilitySnapshot{
		Version:   1,
		Exported:  time.Now().UTC(),
		Tools:     make([]SnapshotTool, 0, len(tools)),
		Variants:  variants,
		Resources: resources,
		Prompts:   prompts,
	}
	for _, t := range tools {
		snap.Tools = append(snap.Tools, SnapshotTool{
			Upstream:   t.Upstream,
			Downstream: t.Downstream,
			SHA256:     t.ApprovedSHA256,
			Descriptor: t.ApprovedDescriptor,
			Spec:       t.Spec,
		})
	}
	return snap, nil
}

// ImportSnapshot validates descriptor fingerprints and imports snapshot entries.
// When approve is true, tools are activated immediately; otherwise their specs
// are saved and descriptors are recorded as pending discovery.
func ImportSnapshot(ctx context.Context, store brokercp.CapabilityStore, raw []byte, approve bool, actor string) (int, error) {
	if store == nil {
		return 0, brokercp.ErrCapabilityDisabled
	}
	var snap CapabilitySnapshot
	if err := json.Unmarshal(raw, &snap, json.RejectUnknownMembers(true)); err != nil {
		return 0, fmt.Errorf("%w: %w", brokercp.ErrToolInvalid, err)
	}
	for _, t := range snap.Tools {
		sum, err := broker.Fingerprint(t.Descriptor)
		if err != nil {
			return 0, fmt.Errorf("%w: %s/%s: %w", brokercp.ErrToolInvalid, t.Upstream, t.Downstream, err)
		}
		if sum != t.SHA256 {
			return 0, fmt.Errorf("%w: %s/%s fingerprint mismatch", brokercp.ErrToolInvalid, t.Upstream, t.Downstream)
		}
		if err := ValidateToolSpec(t.Spec, approve); err != nil {
			return 0, err
		}
	}

	applied := 0
	byUpstream := map[string][]broker.Descriptor{}
	for _, t := range snap.Tools {
		byUpstream[t.Upstream] = append(byUpstream[t.Upstream], t.Descriptor)
	}
	for upstream, descs := range byUpstream {
		seq, err := store.BeginScan(ctx, upstream)
		if err != nil {
			return applied, err
		}
		if _, _, _, err := store.CommitScan(ctx, upstream, seq, descs, DescriptorSignals, false); err != nil {
			return applied, err
		}
	}
	for _, t := range snap.Tools {
		if approve {
			spec := t.Spec
			if _, err := store.ApproveTool(ctx, t.Upstream, t.Downstream, t.SHA256, &spec, actor, 0); err != nil {
				return applied, err
			}
		} else {
			if _, err := store.UpsertToolSpec(ctx, t.Upstream, t.Downstream, t.Spec.ExposedName, t.Spec, actor, 0); err != nil {
				return applied, err
			}
		}
		applied++
	}
	for _, v := range snap.Variants {
		if _, err := store.PutVariant(ctx, v, actor, 0); err != nil {
			return applied, err
		}
		applied++
	}
	for _, r := range snap.Resources {
		if _, err := store.PutResource(ctx, r, actor, 0); err != nil {
			return applied, err
		}
		applied++
	}
	for _, p := range snap.Prompts {
		if _, err := store.PutPrompt(ctx, p, actor, 0); err != nil {
			return applied, err
		}
		applied++
	}
	return applied, nil
}
