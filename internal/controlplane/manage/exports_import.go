package manage

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"go.yaml.in/yaml/v3"
)

type exportBundle struct {
	Upstreams map[string]dynamicUpstreamEnvelope `json:"upstreams,omitempty" yaml:"upstreams,omitempty"`
	Tools     []controlplane.Tool                `json:"tools,omitempty" yaml:"tools,omitempty"`
	Rules     []controlplane.Rule                `json:"rules,omitempty" yaml:"rules,omitempty"`
	Resources []controlplane.Resource            `json:"resources,omitempty" yaml:"resources,omitempty"`
	Prompts   []controlplane.Prompt              `json:"prompts,omitempty" yaml:"prompts,omitempty"`
}

// ImportYAML decodes a YAML (supporting anchors/aliases) or JSON bundle and
// persists upstreams, tools, rules, resources and prompts into the DB stores.
// mode must be "create-only" or "replace".
func (s *ExportsConfigService) ImportYAML(ctx context.Context, raw []byte, mode, actor string) (int, error) {
	if err := s.checkStore(); err != nil {
		return 0, err
	}
	if mode == "" {
		mode = "create-only"
	}
	if mode != "create-only" && mode != "replace" {
		return 0, fmt.Errorf("%w: mode must be create-only or replace", brokercp.ErrExportInvalid)
	}
	var bundle exportBundle
	if err := controlplane.Decode(raw, &bundle); err != nil {
		return 0, fmt.Errorf("%w: %w", brokercp.ErrExportInvalid, err)
	}
	records, err := s.prepareImportExports(bundle)
	if err != nil {
		return 0, err
	}
	upstreamSpecs, err := s.prepareImportUpstreams(bundle.Upstreams)
	if err != nil {
		return 0, err
	}

	applied := 0
	if s.Upstreams != nil && len(upstreamSpecs) > 0 {
		for name, spec := range upstreamSpecs {
			existing, err := s.Upstreams.Get(ctx, name)
			switch {
			case err == nil:
				if mode == "create-only" {
					continue
				}
				if _, err := s.Upstreams.Update(ctx, brokercp.UpstreamRecord{
					Name: name, Enabled: true, Upstream: spec,
				}, existing.Version, brokercp.SecretKeep, nil, nil, actor); err != nil {
					return applied, err
				}
				applied++
			case errors.Is(err, brokercp.ErrUpstreamNotFound):
				if _, err := s.Upstreams.Create(ctx, brokercp.UpstreamRecord{
					Name: name, Enabled: true, Upstream: spec,
				}, nil, actor, 0); err != nil {
					return applied, err
				}
				applied++
			default:
				return applied, err
			}
		}
	}
	if mode == "replace" {
		if err := s.Store.ReplaceAll(ctx, records, actor); err != nil {
			return applied, err
		}
		applied += len(records)
		s.sync()
		return applied, nil
	}
	batch := make([]brokercp.ExportBatchPutItem, 0, len(records))
	for _, record := range records {
		_, err := s.Store.Get(ctx, record.Kind, record.ID)
		switch {
		case err == nil:
			continue
		case !errors.Is(err, brokercp.ErrExportNotFound):
			return applied, err
		}
		batch = append(batch, brokercp.ExportBatchPutItem{Record: record})
	}
	if len(batch) > 0 {
		if _, err := s.Store.BatchPut(ctx, batch, actor); err != nil {
			return applied, err
		}
		applied += len(batch)
	}
	if applied > 0 {
		s.sync()
	}
	return applied, nil
}

func (s *ExportsConfigService) prepareImportUpstreams(upstreams map[string]dynamicUpstreamEnvelope) (map[string]jsontext.Value, error) {
	if len(upstreams) == 0 {
		return nil, nil
	}
	var live, static controlplane.Config
	if s.LiveCfg != nil {
		if c := s.LiveCfg(); c != nil {
			live = *c
		}
	}
	if s.StaticCfg != nil {
		static = s.StaticCfg()
	}
	hasRunner := s.LiveCfg == nil || (live.Runtime != nil && live.Runtime.Endpoint != "")
	out := make(map[string]jsontext.Value, len(upstreams))
	for name, env := range upstreams {
		if _, ok := static.Upstreams[name]; ok {
			return nil, fmt.Errorf("%w: upstream %q is statically configured", brokercp.ErrUpstreamStaticConflict, name)
		}
		u := env.toUpstream()
		if err := controlplane.ValidateDynamicUpstream(live, name, &u, nil); err != nil {
			return nil, fmt.Errorf("%w: %w", brokercp.ErrExportInvalid, err)
		}
		if u.Transport == broker.TransportStdio && !hasRunner {
			return nil, fmt.Errorf("%w: container upstreams require airlock runner (set AIRLOCK_RUNNER_ENDPOINT)", brokercp.ErrExportInvalid)
		}
		spec, err := MarshalDynamicUpstream(u)
		if err != nil {
			return nil, err
		}
		out[name] = spec
	}
	return out, nil
}

func (s *ExportsConfigService) prepareImportExports(bundle exportBundle) ([]brokercp.ExportRecord, error) {
	records := make([]brokercp.ExportRecord, 0, len(bundle.Tools)+len(bundle.Rules)+len(bundle.Resources)+len(bundle.Prompts))
	add := func(kind brokercp.ExportKind, id string, priority int64, raw jsontext.Value) error {
		if err := s.checkStaticExport(kind, id); err != nil {
			return err
		}
		records = append(records, brokercp.ExportRecord{Kind: kind, ID: id, Priority: priority, Enabled: true, Spec: raw})
		return nil
	}
	for _, item := range bundle.Tools {
		raw, err := json.Marshal(item)
		if err != nil {
			return nil, err
		}
		if err := validateToolSpec(item.Name, raw); err != nil {
			return nil, err
		}
		if err := add(brokercp.ExportKindTool, item.Name, 0, raw); err != nil {
			return nil, err
		}
	}
	for i, item := range bundle.Rules {
		if item.Name == "" {
			item.Name = fmt.Sprintf("rule-%03d", i+1)
		}
		raw, err := json.Marshal(item)
		if err != nil {
			return nil, err
		}
		if _, err := validateRuleSpec(raw); err != nil {
			return nil, err
		}
		if err := add(brokercp.ExportKindRule, item.Name, int64(i+1), raw); err != nil {
			return nil, err
		}
	}
	for _, item := range bundle.Resources {
		if item.Name == "" || item.Upstream == "" || item.URITemplate == "" || len(item.Allow) == 0 {
			return nil, fmt.Errorf("%w: resource name, upstream, uriTemplate and allow are required", brokercp.ErrExportInvalid)
		}
		raw, err := json.Marshal(item)
		if err != nil {
			return nil, err
		}
		if err := add(brokercp.ExportKindResource, item.Name, 0, raw); err != nil {
			return nil, err
		}
	}
	for _, item := range bundle.Prompts {
		if item.Name == "" || item.Upstream == "" || item.Prompt == "" {
			return nil, fmt.Errorf("%w: prompt name, upstream and prompt are required", brokercp.ErrExportInvalid)
		}
		raw, err := json.Marshal(item)
		if err != nil {
			return nil, err
		}
		if err := add(brokercp.ExportKindPrompt, item.Name, 0, raw); err != nil {
			return nil, err
		}
	}
	return records, nil
}

// ExportYAML serializes dynamic tools, rules, resources and prompts to YAML.
func (s *ExportsConfigService) ExportYAML(ctx context.Context) ([]byte, error) {
	if err := s.checkStore(); err != nil {
		return nil, err
	}
	records, err := s.Store.List(ctx, "")
	if err != nil {
		return nil, err
	}
	var bundle exportBundle
	for _, rec := range records {
		switch rec.Kind {
		case brokercp.ExportKindTool:
			var t controlplane.Tool
			if json.Unmarshal(rec.Spec, &t) == nil {
				bundle.Tools = append(bundle.Tools, t)
			}
		case brokercp.ExportKindRule:
			var r controlplane.Rule
			if json.Unmarshal(rec.Spec, &r) == nil {
				bundle.Rules = append(bundle.Rules, r)
			}
		case brokercp.ExportKindResource:
			var r controlplane.Resource
			if json.Unmarshal(rec.Spec, &r) == nil {
				bundle.Resources = append(bundle.Resources, r)
			}
		case brokercp.ExportKindPrompt:
			var p controlplane.Prompt
			if json.Unmarshal(rec.Spec, &p) == nil {
				bundle.Prompts = append(bundle.Prompts, p)
			}
		}
	}
	rawJSON, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	var anyDoc any
	if err := json.Unmarshal(rawJSON, &anyDoc); err != nil {
		return nil, err
	}
	return yaml.Marshal(anyDoc)
}

// SeedIfNeeded imports seedPath once per database (marked by bootstrap_seeded).
func (s *ExportsConfigService) SeedIfNeeded(ctx context.Context, seedPath string) error {
	if strings.TrimSpace(seedPath) == "" {
		return nil
	}
	if err := s.checkStore(); err != nil {
		return err
	}
	if _, seeded, err := s.Store.GetMeta(ctx, bootstrapSeedMetaKey); err != nil {
		return err
	} else if seeded {
		return nil
	}
	//nolint:gosec // G304: operator-configured bootstrap seed file
	raw, err := os.ReadFile(seedPath)
	if err != nil {
		return fmt.Errorf("read seed file %q: %w", seedPath, err)
	}
	if _, err := s.ImportYAML(ctx, raw, "create-only", "bootstrap"); err != nil {
		return fmt.Errorf("seed file %q: %w", seedPath, err)
	}
	_, err = s.Store.SetMetaOnce(ctx, bootstrapSeedMetaKey, "true")
	return err
}
