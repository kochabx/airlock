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
func (o *ExportsOverlay) Name() string { return "exports" }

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

	toolIdx := make(map[string]int, len(out.Tools))
	for i, t := range out.Tools {
		toolIdx[t.Name] = i
	}
	resIdx := make(map[string]int, len(out.Resources))
	for i, r := range out.Resources {
		resIdx[r.Name] = i
	}
	promptIdx := make(map[string]int, len(out.Prompts))
	for i, p := range out.Prompts {
		promptIdx[p.Name] = i
	}

	for _, rec := range records {
		if !rec.Enabled {
			continue
		}
		switch rec.Kind {
		case brokercp.ExportKindTool:
			var t controlplane.Tool
			if err := json.Unmarshal(rec.Spec, &t, json.RejectUnknownMembers(true)); err != nil {
				if o.Logger != nil {
					o.Logger.Warn("skipping invalid dynamic tool export", "id", rec.ID, "error", err)
				}
				continue
			}
			if t.Name == "" {
				t.Name = rec.ID
			}
			if !o.upstreamAvailable(cfg.Upstreams, rec, t.Upstream) {
				continue
			}
			if idx, ok := toolIdx[t.Name]; ok {
				out.Tools[idx] = t
			} else {
				toolIdx[t.Name] = len(out.Tools)
				out.Tools = append(out.Tools, t)
			}
		case brokercp.ExportKindRule:
			var r controlplane.Rule
			if err := json.Unmarshal(rec.Spec, &r, json.RejectUnknownMembers(true)); err != nil {
				if o.Logger != nil {
					o.Logger.Warn("skipping invalid dynamic rule export", "id", rec.ID, "error", err)
				}
				continue
			}
			if r.Name == "" {
				r.Name = rec.ID
			}
			if !o.upstreamAvailable(cfg.Upstreams, rec, r.Upstream) {
				continue
			}
			out.Rules = append(out.Rules, r)
		case brokercp.ExportKindResource:
			var r controlplane.Resource
			if err := json.Unmarshal(rec.Spec, &r, json.RejectUnknownMembers(true)); err != nil {
				if o.Logger != nil {
					o.Logger.Warn("skipping invalid dynamic resource export", "id", rec.ID, "error", err)
				}
				continue
			}
			if r.Name == "" {
				r.Name = rec.ID
			}
			if !o.upstreamAvailable(cfg.Upstreams, rec, r.Upstream) {
				continue
			}
			if idx, ok := resIdx[r.Name]; ok {
				out.Resources[idx] = r
			} else {
				resIdx[r.Name] = len(out.Resources)
				out.Resources = append(out.Resources, r)
			}
		case brokercp.ExportKindPrompt:
			var p controlplane.Prompt
			if err := json.Unmarshal(rec.Spec, &p, json.RejectUnknownMembers(true)); err != nil {
				if o.Logger != nil {
					o.Logger.Warn("skipping invalid dynamic prompt export", "id", rec.ID, "error", err)
				}
				continue
			}
			if p.Name == "" {
				p.Name = rec.ID
			}
			if !o.upstreamAvailable(cfg.Upstreams, rec, p.Upstream) {
				continue
			}
			if idx, ok := promptIdx[p.Name]; ok {
				out.Prompts[idx] = p
			} else {
				promptIdx[p.Name] = len(out.Prompts)
				out.Prompts = append(out.Prompts, p)
			}
		}
	}
	return out, rev, nil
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
