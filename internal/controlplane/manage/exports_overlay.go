package manage

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"slices"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
)

// ExportsOverlay applies dynamic tools, rules, resources and prompts from
// ExportsStore onto the baseline configuration.
type ExportsOverlay struct {
	Store  brokercp.ExportsStore
	Logger *slog.Logger
}

// Name implements OverlayProvider.
func (o *ExportsOverlay) Name() string { return brokercp.DomainExports }

// Revision implements OverlayProvider.
func (o *ExportsOverlay) Revision(ctx context.Context) (string, error) {
	if o == nil || o.Store == nil {
		return "", nil
	}
	return o.Store.Revision(ctx)
}

// Apply implements OverlayProvider.
func (o *ExportsOverlay) Apply(ctx context.Context, cfg controlplane.Config, _ bool) (controlplane.Config, string, error) {
	if o == nil || o.Store == nil {
		return cfg, "", nil
	}
	rev, err := o.Store.Revision(ctx)
	if err != nil {
		return cfg, "", fmt.Errorf("read dynamic exports revision: %w", err)
	}
	records, err := o.Store.List(ctx, "")
	if err != nil {
		return cfg, "", fmt.Errorf("list dynamic exports: %w", err)
	}

	out := cfg
	out.Tools = slices.Clone(cfg.Tools)
	out.Rules = slices.Clone(cfg.Rules)
	out.Resources = slices.Clone(cfg.Resources)
	out.Prompts = slices.Clone(cfg.Prompts)
	for _, rec := range records {
		if !rec.Enabled {
			continue
		}
		switch rec.Kind {
		case brokercp.ExportKindTool:
			var item controlplane.Tool
			if o.applyRecord(cfg, rec, &item, &item.Name, &item.Upstream) {
				out.Tools = append(out.Tools, item)
			}
		case brokercp.ExportKindRule:
			var item controlplane.Rule
			if o.applyRecord(cfg, rec, &item, &item.Name, &item.Upstream) {
				out.Rules = append(out.Rules, item)
			}
		case brokercp.ExportKindResource:
			var item controlplane.Resource
			if o.applyRecord(cfg, rec, &item, &item.Name, &item.Upstream) {
				out.Resources = append(out.Resources, item)
			}
		case brokercp.ExportKindPrompt:
			var item controlplane.Prompt
			if o.applyRecord(cfg, rec, &item, &item.Name, &item.Upstream) {
				out.Prompts = append(out.Prompts, item)
			}
		}
	}
	return out, rev, nil
}

func (o *ExportsOverlay) applyRecord(cfg controlplane.Config, rec brokercp.ExportRecord, value any, name, upstream *string) bool {
	if err := json.Unmarshal(rec.Spec, value, json.RejectUnknownMembers(true)); err != nil {
		if o.Logger != nil {
			o.Logger.Warn("skipping invalid dynamic export", "kind", rec.Kind, "id", rec.ID, "error", err)
		}
		return false
	}
	if *name == "" {
		*name = rec.ID
	}
	return o.upstreamAvailable(cfg.Upstreams, rec, *upstream) && !o.shadowed(cfg, rec, *name)
}

func (o *ExportsOverlay) upstreamAvailable(upstreams map[string]controlplane.Upstream, rec brokercp.ExportRecord, upstream string) bool {
	if _, ok := upstreams[upstream]; ok {
		return true
	}
	if o.Logger != nil {
		o.Logger.Warn("skipping dynamic export referencing unavailable upstream",
			"kind", rec.Kind, "id", rec.ID, "upstream", upstream)
	}
	return false
}

func (o *ExportsOverlay) shadowed(cfg controlplane.Config, rec brokercp.ExportRecord, name string) bool {
	if !staticExportExists(cfg, rec.Kind, name) {
		return false
	}
	if o.Logger != nil {
		o.Logger.Warn("dynamic export shadowed by static configuration", "kind", rec.Kind, "id", rec.ID, "name", name)
	}
	return true
}
