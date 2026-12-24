package manage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"slices"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/controlplane"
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
	StaticCfg   func() controlplane.Config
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
		s.RequestSync(brokercp.DomainExports, brokercp.PendingExports)
	}
}

func (s *ExportsConfigService) List(ctx context.Context, kind brokercp.ExportKind) ([]brokercp.ExportRecord, error) {
	if err := s.checkStore(); err != nil {
		return nil, err
	}
	return s.Store.List(ctx, kind)
}

func staticExportExists(cfg controlplane.Config, kind brokercp.ExportKind, name string) bool {
	if name == "" {
		return false
	}
	switch kind {
	case brokercp.ExportKindTool:
		return slices.ContainsFunc(cfg.Tools, func(t controlplane.Tool) bool { return t.Name == name })
	case brokercp.ExportKindRule:
		return slices.ContainsFunc(cfg.Rules, func(r controlplane.Rule) bool { return r.Name == name })
	case brokercp.ExportKindResource:
		return slices.ContainsFunc(cfg.Resources, func(r controlplane.Resource) bool { return r.Name == name })
	case brokercp.ExportKindPrompt:
		return slices.ContainsFunc(cfg.Prompts, func(p controlplane.Prompt) bool { return p.Name == name })
	default:
		return false
	}
}

func (s *ExportsConfigService) checkStaticExport(kind brokercp.ExportKind, name string) error {
	if s.StaticCfg != nil {
		if staticExportExists(s.StaticCfg(), kind, name) {
			return fmt.Errorf("%w: %s %q is declared in static configuration", brokercp.ErrExportConflict, kind, name)
		}
	}
	return nil
}

func validateToolSpec(name string, raw jsontext.Value) error {
	var t controlplane.Tool
	if err := json.Unmarshal(raw, &t, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("%w: %w", brokercp.ErrExportInvalid, err)
	}
	if t.Name == "" {
		t.Name = name
	}
	if t.Name != name || t.Name == "" || t.Upstream == "" || t.Tool == "" {
		return fmt.Errorf("%w: name, upstream and tool are required", brokercp.ErrExportInvalid)
	}
	if t.Access != "" && !slices.Contains([]string{
		string(broker.AccessDeny), string(broker.AccessRead), string(broker.AccessWrite), string(broker.AccessDestructive),
	}, t.Access) {
		return fmt.Errorf("%w: invalid access %q", brokercp.ErrExportInvalid, t.Access)
	}
	return nil
}

func (s *ExportsConfigService) PutTool(ctx context.Context, name string, raw jsontext.Value, enabled bool,
	version int64, actor string) (brokercp.ExportRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ExportRecord{}, err
	}
	if err := s.checkStaticExport(brokercp.ExportKindTool, name); err != nil {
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
func (s *ExportsConfigService) BatchPutTools(ctx context.Context, items []brokercp.ExportToolBatchItem,
	actor string) ([]brokercp.ExportRecord, error) {
	if err := s.checkStore(); err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("%w: items must not be empty", brokercp.ErrExportInvalid)
	}
	for _, item := range items {
		if err := s.checkStaticExport(brokercp.ExportKindTool, item.Name); err != nil {
			return nil, err
		}
		if err := validateToolSpec(item.Name, item.Spec); err != nil {
			return nil, err
		}
	}
	batch := make([]brokercp.ExportBatchPutItem, 0, len(items))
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
		batch = append(batch, brokercp.ExportBatchPutItem{
			Record: brokercp.ExportRecord{
				Kind:    brokercp.ExportKindTool,
				ID:      item.Name,
				Enabled: enabled,
				Spec:    item.Spec,
			},
			ExpectedVersion: version,
		})
	}
	out, err := s.Store.BatchPut(ctx, batch, actor)
	if err != nil {
		return nil, err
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

func (s *ExportsConfigService) CreateRule(ctx context.Context, raw jsontext.Value, enabled bool,
	actor string) (brokercp.ExportRecord, error) {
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
	if err := s.checkStaticExport(brokercp.ExportKindRule, id); err != nil {
		return brokercp.ExportRecord{}, err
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

func (s *ExportsConfigService) UpdateRule(ctx context.Context, id string, raw jsontext.Value, enabled bool,
	priority, version int64, actor string) (brokercp.ExportRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ExportRecord{}, err
	}
	rule, err := validateRuleSpec(raw)
	if err != nil {
		return brokercp.ExportRecord{}, err
	}
	if err := s.checkStaticExport(brokercp.ExportKindRule, id); err != nil {
		return brokercp.ExportRecord{}, err
	}
	if err := s.checkStaticExport(brokercp.ExportKindRule, rule.Name); err != nil {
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

func (s *ExportsConfigService) PutResource(ctx context.Context, name string, raw jsontext.Value, enabled bool,
	version int64, actor string) (brokercp.ExportRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ExportRecord{}, err
	}
	if err := s.checkStaticExport(brokercp.ExportKindResource, name); err != nil {
		return brokercp.ExportRecord{}, err
	}
	var res controlplane.Resource
	if err := json.Unmarshal(raw, &res, json.RejectUnknownMembers(true)); err != nil {
		return brokercp.ExportRecord{}, fmt.Errorf("%w: %w", brokercp.ErrExportInvalid, err)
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

func (s *ExportsConfigService) PutPrompt(ctx context.Context, name string, raw jsontext.Value, enabled bool,
	version int64, actor string) (brokercp.ExportRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ExportRecord{}, err
	}
	if err := s.checkStaticExport(brokercp.ExportKindPrompt, name); err != nil {
		return brokercp.ExportRecord{}, err
	}
	var p controlplane.Prompt
	if err := json.Unmarshal(raw, &p, json.RejectUnknownMembers(true)); err != nil {
		return brokercp.ExportRecord{}, fmt.Errorf("%w: %w", brokercp.ErrExportInvalid, err)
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
func (s *ExportsConfigService) Preview(ctx context.Context, kind brokercp.ExportKind,
	raw jsontext.Value) (brokercp.ExportPreviewResult, error) {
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
			return out, fmt.Errorf("%w: %w", brokercp.ErrExportInvalid, err)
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

func validateRuleSpec(raw jsontext.Value) (controlplane.Rule, error) {
	var r controlplane.Rule
	if err := json.Unmarshal(raw, &r, json.RejectUnknownMembers(true)); err != nil {
		return r, fmt.Errorf("%w: %w", brokercp.ErrExportInvalid, err)
	}
	if len(r.Match) == 0 {
		return r, fmt.Errorf("%w: match must have at least one pattern", brokercp.ErrExportInvalid)
	}
	if r.Upstream == "" {
		return r, fmt.Errorf("%w: upstream is required", brokercp.ErrExportInvalid)
	}
	if !slices.Contains([]string{string(broker.AccessDeny), string(broker.AccessRead), string(broker.AccessWrite)}, r.Access) {
		return r, fmt.Errorf("%w: access must be deny, read, or write", brokercp.ErrExportInvalid)
	}
	return r, nil
}

func newRuleID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "rule-" + hex.EncodeToString(b[:])
}
