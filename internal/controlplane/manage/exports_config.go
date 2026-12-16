package manage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/controlplane"
	"go.yaml.in/yaml/v3"
)

const bootstrapSeedMetaKey = "bootstrap_seeded"

// ExportsConfigService manages dynamic tools, rules, resources, prompts,
// dry-run previews, and declarative YAML seed/import/export.
type ExportsConfigService struct {
	Store       brokercp.ExportsStore
	Reviews     brokercp.ReviewStore
	Upstreams   brokercp.UpstreamStore
	Roles       iam.RoleStore
	LiveCfg     func() *controlplane.Config
	RequestSync func(reason string, kinds ...brokercp.PendingKind)
}

func (s *ExportsConfigService) checkStore() error {
	if s == nil || s.Store == nil {
		return brokercp.ErrExportDisabled
	}
	return nil
}

func (s *ExportsConfigService) sync() {
	if s.RequestSync != nil {
		s.RequestSync("exports", brokercp.PendingExports)
	}
}

func (s *ExportsConfigService) List(ctx context.Context, kind brokercp.ExportKind) ([]brokercp.ExportRecord, error) {
	if err := s.checkStore(); err != nil {
		return nil, err
	}
	return s.Store.List(ctx, kind)
}

// ExportToolBatchItem represents one tool entry in a batch upsert request.
type ExportToolBatchItem struct {
	Name    string         `json:"name"`
	Enabled *bool          `json:"enabled"`
	Version int64          `json:"version"`
	Spec    jsontext.Value `json:"spec"`
}

func validateToolSpec(name string, raw jsontext.Value) error {
	var t controlplane.Tool
	if err := json.Unmarshal(raw, &t, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("%w: %v", brokercp.ErrExportInvalid, err)
	}
	if t.Name == "" {
		t.Name = name
	}
	if t.Name != name || t.Name == "" || t.Upstream == "" || t.Tool == "" {
		return fmt.Errorf("%w: name, upstream and tool are required", brokercp.ErrExportInvalid)
	}
	if t.Access != "" && !slices.Contains([]string{"deny", "read", "write", "destructive"}, t.Access) {
		return fmt.Errorf("%w: invalid access %q", brokercp.ErrExportInvalid, t.Access)
	}
	return nil
}

func (s *ExportsConfigService) PutTool(ctx context.Context, name string, raw jsontext.Value, enabled bool, version int64, actor string) (brokercp.ExportRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ExportRecord{}, err
	}
	if err := validateToolSpec(name, raw); err != nil {
		return brokercp.ExportRecord{}, err
	}
	if version == 0 {
		if existing, err := s.Store.Get(ctx, brokercp.ExportKindTool, name); err == nil {
			version = existing.Version
		}
	}
	rec, err := s.Store.Put(ctx, brokercp.ExportRecord{
		Kind:    brokercp.ExportKindTool,
		ID:      name,
		Enabled: enabled,
		Spec:    raw,
	}, actor, version)
	if err != nil {
		return brokercp.ExportRecord{}, err
	}
	s.sync()
	return rec, nil
}

// BatchPutTools validates and stores multiple tool overrides in one batch,
// triggering a single sync afterward.
func (s *ExportsConfigService) BatchPutTools(ctx context.Context, items []ExportToolBatchItem, actor string) ([]brokercp.ExportRecord, error) {
	if err := s.checkStore(); err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("%w: items must not be empty", brokercp.ErrExportInvalid)
	}
	for _, item := range items {
		if err := validateToolSpec(item.Name, item.Spec); err != nil {
			return nil, err
		}
	}
	out := make([]brokercp.ExportRecord, 0, len(items))
	for _, item := range items {
		enabled := true
		if item.Enabled != nil {
			enabled = *item.Enabled
		}
		version := item.Version
		if version == 0 {
			if existing, err := s.Store.Get(ctx, brokercp.ExportKindTool, item.Name); err == nil {
				version = existing.Version
			}
		}
		rec, err := s.Store.Put(ctx, brokercp.ExportRecord{
			Kind:    brokercp.ExportKindTool,
			ID:      item.Name,
			Enabled: enabled,
			Spec:    item.Spec,
		}, actor, version)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	s.sync()
	return out, nil
}

func (s *ExportsConfigService) Delete(ctx context.Context, kind brokercp.ExportKind, id string, version int64) error {
	if err := s.checkStore(); err != nil {
		return err
	}
	if err := s.Store.Delete(ctx, kind, id, version); err != nil {
		return err
	}
	s.sync()
	return nil
}

func (s *ExportsConfigService) CreateRule(ctx context.Context, raw jsontext.Value, enabled bool, actor string) (brokercp.ExportRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ExportRecord{}, err
	}
	r, err := validateRuleSpec(raw)
	if err != nil {
		return brokercp.ExportRecord{}, err
	}
	id := r.Name
	if id == "" {
		id = newRuleID()
	}
	existing, err := s.Store.List(ctx, brokercp.ExportKindRule)
	if err != nil {
		return brokercp.ExportRecord{}, err
	}
	var maxPrio int64
	for _, item := range existing {
		if item.Priority > maxPrio {
			maxPrio = item.Priority
		}
	}
	rec, err := s.Store.Put(ctx, brokercp.ExportRecord{
		Kind:     brokercp.ExportKindRule,
		ID:       id,
		Priority: maxPrio + 1,
		Enabled:  enabled,
		Spec:     raw,
	}, actor, 0)
	if err != nil {
		return brokercp.ExportRecord{}, err
	}
	s.sync()
	return rec, nil
}

func (s *ExportsConfigService) UpdateRule(ctx context.Context, id string, raw jsontext.Value, enabled bool, priority, version int64, actor string) (brokercp.ExportRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ExportRecord{}, err
	}
	if _, err := validateRuleSpec(raw); err != nil {
		return brokercp.ExportRecord{}, err
	}
	if priority == 0 {
		if cur, err := s.Store.Get(ctx, brokercp.ExportKindRule, id); err == nil {
			priority = cur.Priority
		}
	}
	rec, err := s.Store.Put(ctx, brokercp.ExportRecord{
		Kind:     brokercp.ExportKindRule,
		ID:       id,
		Priority: priority,
		Enabled:  enabled,
		Spec:     raw,
	}, actor, version)
	if err != nil {
		return brokercp.ExportRecord{}, err
	}
	s.sync()
	return rec, nil
}

func (s *ExportsConfigService) ReorderRules(ctx context.Context, ids []string, actor string) error {
	if err := s.checkStore(); err != nil {
		return err
	}
	if len(ids) == 0 {
		return fmt.Errorf("%w: ids must not be empty", brokercp.ErrExportInvalid)
	}
	if err := s.Store.ReorderRules(ctx, ids, actor); err != nil {
		return err
	}
	s.sync()
	return nil
}

func (s *ExportsConfigService) PutResource(ctx context.Context, name string, raw jsontext.Value, enabled bool, version int64, actor string) (brokercp.ExportRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ExportRecord{}, err
	}
	var res controlplane.Resource
	if err := json.Unmarshal(raw, &res, json.RejectUnknownMembers(true)); err != nil {
		return brokercp.ExportRecord{}, fmt.Errorf("%w: %v", brokercp.ErrExportInvalid, err)
	}
	if res.Name == "" {
		res.Name = name
	}
	if res.Name != name || res.Name == "" || res.Upstream == "" || res.URITemplate == "" || len(res.Allow) == 0 {
		return brokercp.ExportRecord{}, fmt.Errorf("%w: name, upstream, uriTemplate and allow are required", brokercp.ErrExportInvalid)
	}
	rec, err := s.Store.Put(ctx, brokercp.ExportRecord{
		Kind:    brokercp.ExportKindResource,
		ID:      name,
		Enabled: enabled,
		Spec:    raw,
	}, actor, version)
	if err != nil {
		return brokercp.ExportRecord{}, err
	}
	s.sync()
	return rec, nil
}

func (s *ExportsConfigService) PutPrompt(ctx context.Context, name string, raw jsontext.Value, enabled bool, version int64, actor string) (brokercp.ExportRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ExportRecord{}, err
	}
	var p controlplane.Prompt
	if err := json.Unmarshal(raw, &p, json.RejectUnknownMembers(true)); err != nil {
		return brokercp.ExportRecord{}, fmt.Errorf("%w: %v", brokercp.ErrExportInvalid, err)
	}
	if p.Name == "" {
		p.Name = name
	}
	if p.Name != name || p.Name == "" || p.Upstream == "" || p.Prompt == "" {
		return brokercp.ExportRecord{}, fmt.Errorf("%w: name, upstream and prompt are required", brokercp.ErrExportInvalid)
	}
	rec, err := s.Store.Put(ctx, brokercp.ExportRecord{
		Kind:    brokercp.ExportKindPrompt,
		ID:      name,
		Enabled: enabled,
		Spec:    raw,
	}, actor, version)
	if err != nil {
		return brokercp.ExportRecord{}, err
	}
	s.sync()
	return rec, nil
}

// Preview evaluates a draft tool or rule against discovered/reviewed downstream
// descriptors without persisting anything.
func (s *ExportsConfigService) Preview(ctx context.Context, kind brokercp.ExportKind, raw jsontext.Value) (brokercp.ExportPreviewResult, error) {
	var out brokercp.ExportPreviewResult
	if s.Reviews == nil {
		return out, nil
	}
	reviews, err := s.Reviews.List(ctx, "")
	if err != nil {
		return out, err
	}
	switch kind {
	case brokercp.ExportKindTool:
		var t controlplane.Tool
		if err := json.Unmarshal(raw, &t, json.RejectUnknownMembers(true)); err != nil {
			return out, fmt.Errorf("%w: %v", brokercp.ErrExportInvalid, err)
		}
		state := "not_discovered"
		for _, rev := range reviews {
			if rev.Upstream == t.Upstream && rev.Tool == t.Tool {
				state = string(rev.State)
				break
			}
		}
		out.Matched = append(out.Matched, brokercp.ExportPreviewItem{
			ExposedName: t.Name,
			Upstream:    t.Upstream,
			Downstream:  t.Tool,
			Access:      t.Access,
			Source:      "tool",
			ReviewState: state,
		})
		if state != string(brokercp.ReviewApproved) {
			out.Warnings = append(out.Warnings, fmt.Sprintf("tool %s.%s is currently %s (must be approved before agents can call it)", t.Upstream, t.Tool, state))
		}
	case brokercp.ExportKindRule:
		r, err := validateRuleSpec(raw)
		if err != nil {
			return out, err
		}
		ups := r.Upstreams()
		if len(ups) == 0 {
			return out, nil
		}
		seen := map[string]bool{}
		for _, rev := range reviews {
			if rev.Upstream != ups[0] || !r.Matches(rev.Tool) || seen[rev.Tool] {
				continue
			}
			seen[rev.Tool] = true
			out.Matched = append(out.Matched, brokercp.ExportPreviewItem{
				ExposedName: r.ExposedName(rev.Tool),
				Upstream:    rev.Upstream,
				Downstream:  rev.Tool,
				Access:      r.Access,
				Source:      "rule",
				ReviewState: string(rev.State),
			})
		}
		if len(out.Matched) == 0 {
			out.Warnings = append(out.Warnings, "rule did not match any currently discovered downstream tools")
		}
	default:
		return out, fmt.Errorf("%w: preview supports tool or rule", brokercp.ErrExportInvalid)
	}
	return out, nil
}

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
	return s.importYAML(ctx, raw, mode, actor, false)
}

func (s *ExportsConfigService) importYAML(ctx context.Context, raw []byte, mode, actor string, allowPrivateByDefault bool) (int, error) {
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
		return 0, fmt.Errorf("%w: %v", brokercp.ErrExportInvalid, err)
	}
	applied := 0
	if s.Upstreams != nil && len(bundle.Upstreams) > 0 {
		for name, env := range bundle.Upstreams {
			u := env.toUpstream()
			if allowPrivateByDefault {
				u.AllowPrivateNetwork = true
				if u.OpenAPI != nil {
					u.OpenAPI.AllowPrivateNetwork = true
				}
			}
			spec, err := MarshalDynamicUpstream(u)
			if err != nil {
				return applied, err
			}
			existing, err := s.Upstreams.Get(ctx, name)
			if err == nil {
				if mode == "create-only" {
					continue
				}
				if _, err := s.Upstreams.Update(ctx, brokercp.UpstreamRecord{
					Name: name, Enabled: true, Upstream: spec,
				}, existing.Version, brokercp.SecretKeep, nil, nil, actor); err != nil {
					return applied, err
				}
				applied++
			} else if errors.Is(err, brokercp.ErrUpstreamNotFound) {
				if _, err := s.Upstreams.Create(ctx, brokercp.UpstreamRecord{
					Name: name, Enabled: true, Upstream: spec,
				}, nil, actor, 0); err != nil {
					return applied, err
				}
				applied++
			} else {
				return applied, err
			}
		}
	}
	if mode == "replace" {
		existing, err := s.Store.List(ctx, "")
		if err != nil {
			return applied, err
		}
		for _, rec := range existing {
			if err := s.Store.Delete(ctx, rec.Kind, rec.ID, rec.Version); err != nil {
				return applied, err
			}
		}
	}
	for _, t := range bundle.Tools {
		spec, err := json.Marshal(t)
		if err != nil {
			return applied, err
		}
		var ver int64
		if existing, err := s.Store.Get(ctx, brokercp.ExportKindTool, t.Name); err == nil {
			if mode == "create-only" {
				continue
			}
			ver = existing.Version
		}
		if _, err := s.Store.Put(ctx, brokercp.ExportRecord{
			Kind: brokercp.ExportKindTool, ID: t.Name, Enabled: true, Spec: spec,
		}, actor, ver); err != nil {
			return applied, err
		}
		applied++
	}
	for i, r := range bundle.Rules {
		id := r.Name
		if id == "" {
			id = fmt.Sprintf("rule-%03d", i+1)
			r.Name = id
		}
		spec, err := json.Marshal(r)
		if err != nil {
			return applied, err
		}
		var ver int64
		if existing, err := s.Store.Get(ctx, brokercp.ExportKindRule, id); err == nil {
			if mode == "create-only" {
				continue
			}
			ver = existing.Version
		}
		if _, err := s.Store.Put(ctx, brokercp.ExportRecord{
			Kind: brokercp.ExportKindRule, ID: id, Priority: int64(i + 1), Enabled: true, Spec: spec,
		}, actor, ver); err != nil {
			return applied, err
		}
		applied++
	}
	for _, res := range bundle.Resources {
		spec, err := json.Marshal(res)
		if err != nil {
			return applied, err
		}
		var ver int64
		if existing, err := s.Store.Get(ctx, brokercp.ExportKindResource, res.Name); err == nil {
			if mode == "create-only" {
				continue
			}
			ver = existing.Version
		}
		if _, err := s.Store.Put(ctx, brokercp.ExportRecord{
			Kind: brokercp.ExportKindResource, ID: res.Name, Enabled: true, Spec: spec,
		}, actor, ver); err != nil {
			return applied, err
		}
		applied++
	}
	for _, p := range bundle.Prompts {
		spec, err := json.Marshal(p)
		if err != nil {
			return applied, err
		}
		var ver int64
		if existing, err := s.Store.Get(ctx, brokercp.ExportKindPrompt, p.Name); err == nil {
			if mode == "create-only" {
				continue
			}
			ver = existing.Version
		}
		if _, err := s.Store.Put(ctx, brokercp.ExportRecord{
			Kind: brokercp.ExportKindPrompt, ID: p.Name, Enabled: true, Spec: spec,
		}, actor, ver); err != nil {
			return applied, err
		}
		applied++
	}
	if applied > 0 {
		s.sync()
	}
	return applied, nil
}

// ExportYAML renders the current dynamic exports (and dynamic upstreams) as YAML.
func (s *ExportsConfigService) ExportYAML(ctx context.Context) ([]byte, error) {
	if err := s.checkStore(); err != nil {
		return nil, err
	}
	var bundle exportBundle
	if s.Upstreams != nil {
		ups, err := s.Upstreams.List(ctx)
		if err != nil {
			return nil, err
		}
		if len(ups) > 0 {
			bundle.Upstreams = make(map[string]dynamicUpstreamEnvelope, len(ups))
			for _, rec := range ups {
				if u, err := UnmarshalDynamicUpstream(rec.Upstream); err == nil {
					bundle.Upstreams[rec.Name] = toDynamicUpstreamEnvelope(u)
				}
			}
		}
	}
	records, err := s.Store.List(ctx, "")
	if err != nil {
		return nil, err
	}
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
			var res controlplane.Resource
			if json.Unmarshal(rec.Spec, &res) == nil {
				bundle.Resources = append(bundle.Resources, res)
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
	if _, err := s.importYAML(ctx, raw, "create-only", "bootstrap", true); err != nil {
		return fmt.Errorf("seed file %q: %w", seedPath, err)
	}
	_, err = s.Store.SetMetaOnce(ctx, bootstrapSeedMetaKey, "true")
	return err
}

func validateRuleSpec(raw jsontext.Value) (controlplane.Rule, error) {
	var r controlplane.Rule
	if err := json.Unmarshal(raw, &r, json.RejectUnknownMembers(true)); err != nil {
		return r, fmt.Errorf("%w: %v", brokercp.ErrExportInvalid, err)
	}
	if len(r.Match) == 0 {
		return r, fmt.Errorf("%w: match must have at least one pattern", brokercp.ErrExportInvalid)
	}
	if r.Upstream == "" {
		return r, fmt.Errorf("%w: upstream is required", brokercp.ErrExportInvalid)
	}
	if !slices.Contains([]string{"deny", "read", "write"}, r.Access) {
		return r, fmt.Errorf("%w: access must be deny, read, or write", brokercp.ErrExportInvalid)
	}
	return r, nil
}

func newRuleID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "rule-" + hex.EncodeToString(b[:])
}
