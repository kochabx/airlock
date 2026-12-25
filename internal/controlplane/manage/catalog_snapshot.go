package manage

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
)

const bootstrapSeedMetaKey = "bootstrap_seeded"

// SeedImport imports a SeedDocument once into an empty durable catalog/upstream store.
func SeedImport(
	ctx context.Context,
	store brokercp.CatalogStore,
	upstreams brokercp.UpstreamStore,
	raw []byte,
	actor string,
	liveCfg controlplane.Config,
) (int, error) {
	if store == nil {
		return 0, brokercp.ErrCatalogDisabled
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
		spec := t.ToolSpec
		if spec.Access != "" && spec.Access != string(broker.AccessDeny) {
			spec.AutoApproveFirst = true
		}
		if t.Downstream == "*" {
			if t.Upstream == "" {
				return applied, fmt.Errorf("%w: wildcard seed tool requires upstream", brokercp.ErrToolInvalid)
			}
			rawSpec, err := json.Marshal(spec)
			if err != nil {
				return applied, err
			}
			if _, err := store.SetMetaOnce(ctx, brokercp.SeedDefaultMetaPrefix+t.Upstream, string(rawSpec)); err != nil {
				return applied, err
			}
			applied++
			continue
		}
		if _, err := store.UpsertToolSpec(ctx, t.Upstream, t.Downstream, t.ExposedName, spec, actor, 0); err != nil {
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
	store brokercp.CatalogStore,
	upstreams brokercp.UpstreamStore,
	raw []byte,
	actor string,
	liveCfg controlplane.Config,
) (bool, int, error) {
	if store == nil {
		return false, 0, brokercp.ErrCatalogDisabled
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
