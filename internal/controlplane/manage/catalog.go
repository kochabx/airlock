package manage

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/dataplane/binding"
	"github.com/kochabx/airlock/internal/controlplane"
)

// CatalogService manages unified tools, derived variants, resources, prompts,
// and tool views.
type CatalogService struct {
	Store       brokercp.CatalogStore
	Upstreams   brokercp.UpstreamStore
	Roles       iam.RoleStore
	LiveCfg     func() *controlplane.Config
	RequestSync func(reason string, kinds ...brokercp.PendingKind)
	WriteAudit  func(ctx context.Context, event audit.Event)
}

const (
	auditOutcomeToolApproved       = "tool_approved"
	auditOutcomeToolsBatchApproved = "tools_batch_approved"
	auditOutcomeToolDisabled       = "tool_disabled"
	auditOutcomeToolRejected       = "tool_rejected"
	auditOutcomeToolsBatchRejected = "tools_batch_rejected"
	auditTargetBatch               = "batch"
	batchAuditMaxNames             = 10
)

func defaultExposedName(upstream, downstream string) string {
	return upstream + "." + downstream
}

func prepareApproveSpec(spec brokercp.ToolSpec) (brokercp.ToolSpec, error) {
	if spec.Access == "" {
		spec.Access = string(broker.AccessRead)
	}
	if err := ValidateToolSpec(spec, true); err != nil {
		return brokercp.ToolSpec{}, err
	}
	return spec, nil
}

func (s *CatalogService) checkStore() error {
	if s == nil || s.Store == nil {
		return brokercp.ErrCatalogDisabled
	}
	return nil
}

func (s *CatalogService) sync() {
	if s.RequestSync != nil {
		s.RequestSync(brokercp.DomainCatalog, brokercp.PendingCatalog)
	}
}

func (s *CatalogService) auditEvent(ctx context.Context, actor, outcome, target, detail string) {
	if s.WriteAudit == nil {
		return
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	s.WriteAudit(writeCtx, audit.Event{
		Time:      time.Now().UTC(),
		TraceID:   uuid.NewV7().String(),
		Principal: actor,
		Agent:     broker.AgentConsole,
		Tool:      "catalog/" + target,
		Decision:  broker.DecisionAllow,
		Reason:    detail,
		Result:    outcome,
	})
}

func (s *CatalogService) ListTools(ctx context.Context, upstream string, state brokercp.ToolState) ([]brokercp.ToolRecord, error) {
	if err := s.checkStore(); err != nil {
		return nil, err
	}
	return s.Store.ListTools(ctx, upstream, state)
}

func (s *CatalogService) GetTool(ctx context.Context, upstream, downstream string) (brokercp.ToolRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ToolRecord{}, err
	}
	return s.Store.GetTool(ctx, upstream, downstream)
}

func (s *CatalogService) ListVariants(ctx context.Context, upstream, downstream string) ([]brokercp.ToolVariant, error) {
	if err := s.checkStore(); err != nil {
		return nil, err
	}
	return s.Store.ListVariants(ctx, upstream, downstream)
}

// ValidateToolSpec checks governance attributes before persistence or activation.
func ValidateToolSpec(spec brokercp.ToolSpec, requireAccess bool) error {
	if spec.Access != "" && spec.Access != string(broker.AccessRead) && spec.Access != string(broker.AccessWrite) {
		return fmt.Errorf("%w: access must be read or write (got %q)", brokercp.ErrToolInvalid, spec.Access)
	}
	if requireAccess && spec.Access == "" {
		return fmt.Errorf("%w: access is required", brokercp.ErrToolInvalid)
	}
	if spec.Access == string(broker.AccessWrite) {
		if strings.TrimSpace(spec.Impact) == "" {
			return fmt.Errorf("%w: write tools require impact", brokercp.ErrToolInvalid)
		}
		if spec.Retries != 0 {
			return fmt.Errorf("%w: write tools cannot configure retries", brokercp.ErrToolInvalid)
		}
	}
	if spec.CacheSeconds > 0 && spec.Access != string(broker.AccessRead) {
		return fmt.Errorf("%w: cacheSeconds is only valid for read tools", brokercp.ErrToolInvalid)
	}
	return nil
}

func (s *CatalogService) UpsertToolSpec(
	ctx context.Context,
	upstream, downstream string,
	spec brokercp.ToolSpec,
	actor string,
	expectedVersion int64,
) (brokercp.ToolRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ToolRecord{}, err
	}
	if err := ValidateToolSpec(spec, false); err != nil {
		return brokercp.ToolRecord{}, err
	}
	exposedName := spec.ExposedName
	if exposedName == "" {
		exposedName = defaultExposedName(upstream, downstream)
	}
	rec, err := s.Store.UpsertToolSpec(ctx, upstream, downstream, exposedName, spec, actor, expectedVersion)
	if err != nil {
		return brokercp.ToolRecord{}, err
	}
	if rec.State == brokercp.ToolActive {
		s.sync()
	}
	return rec, nil
}

func (s *CatalogService) ApproveTool(
	ctx context.Context,
	upstream, downstream, expectedSHA256 string,
	spec *brokercp.ToolSpec,
	actor string,
	expectedVersion int64,
) (brokercp.ToolRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ToolRecord{}, err
	}
	var prepared brokercp.ToolSpec
	if spec != nil {
		var err error
		prepared, err = prepareApproveSpec(*spec)
		if err != nil {
			return brokercp.ToolRecord{}, err
		}
	} else {
		cur, err := s.Store.GetTool(ctx, upstream, downstream)
		if err != nil {
			return brokercp.ToolRecord{}, err
		}
		prepared, err = prepareApproveSpec(cur.Spec)
		if err != nil {
			return brokercp.ToolRecord{}, err
		}
	}
	rec, err := s.Store.ApproveTool(ctx, upstream, downstream, expectedSHA256, &prepared, actor, expectedVersion)
	if err != nil {
		return brokercp.ToolRecord{}, err
	}
	s.auditEvent(ctx, actor, auditOutcomeToolApproved, upstream+"/"+downstream, "sha256="+rec.ApprovedSHA256)
	s.sync()
	return rec, nil
}

func (s *CatalogService) BatchApproveTools(
	ctx context.Context,
	items []brokercp.BatchToolItem,
	actor string,
) ([]brokercp.ToolRecord, []brokercp.BatchToolFailure, error) {
	if err := s.checkStore(); err != nil {
		return nil, nil, err
	}
	approved, failed, err := s.Store.BatchApproveTools(ctx, items, actor, prepareApproveSpec)
	if err != nil {
		return nil, nil, err
	}
	if len(approved) > 0 {
		s.auditEvent(ctx, actor, auditOutcomeToolsBatchApproved, auditTargetBatch, batchAuditDetail(approved))
		s.sync()
	}
	return approved, failed, nil
}

func (s *CatalogService) DisableTool(ctx context.Context, upstream, downstream, actor string, expectedVersion int64) (brokercp.ToolRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ToolRecord{}, err
	}
	rec, err := s.Store.SetToolState(ctx, upstream, downstream, brokercp.ToolDisabled, actor, expectedVersion)
	if err != nil {
		return brokercp.ToolRecord{}, err
	}
	s.auditEvent(ctx, actor, auditOutcomeToolDisabled, upstream+"/"+downstream, "disabled")
	s.sync()
	return rec, nil
}

func (s *CatalogService) RejectTool(ctx context.Context, upstream, downstream, actor string, expectedVersion int64) (brokercp.ToolRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ToolRecord{}, err
	}
	rec, err := s.Store.SetToolState(ctx, upstream, downstream, brokercp.ToolRejected, actor, expectedVersion)
	if err != nil {
		return brokercp.ToolRecord{}, err
	}
	s.auditEvent(ctx, actor, auditOutcomeToolRejected, upstream+"/"+downstream, "rejected")
	s.sync()
	return rec, nil
}

func (s *CatalogService) BatchRejectTools(
	ctx context.Context,
	items []brokercp.BatchToolItem,
	actor string,
) ([]brokercp.ToolRecord, []brokercp.BatchToolFailure, error) {
	if err := s.checkStore(); err != nil {
		return nil, nil, err
	}
	rejected, failed, err := s.Store.BatchSetToolState(ctx, items, brokercp.ToolRejected, actor)
	if err != nil {
		return nil, nil, err
	}
	if len(rejected) > 0 {
		s.auditEvent(ctx, actor, auditOutcomeToolsBatchRejected, auditTargetBatch, batchAuditDetail(rejected))
		s.sync()
	}
	return rejected, failed, nil
}

func batchAuditDetail(records []brokercp.ToolRecord) string {
	names := make([]string, 0, min(len(records), batchAuditMaxNames))
	for i, rec := range records {
		if i >= batchAuditMaxNames {
			break
		}
		names = append(names, rec.Upstream+"/"+rec.Downstream)
	}
	detail := fmt.Sprintf("count=%d tools=%s", len(records), strings.Join(names, ","))
	if len(records) > batchAuditMaxNames {
		detail += fmt.Sprintf(" (+%d more)", len(records)-batchAuditMaxNames)
	}
	return detail
}

func (s *CatalogService) PutVariant(ctx context.Context, v brokercp.ToolVariant, actor string, expectedVersion int64) (brokercp.ToolVariant, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ToolVariant{}, err
	}
	parent, err := s.Store.GetTool(ctx, v.Upstream, v.Downstream)
	if err != nil {
		return brokercp.ToolVariant{}, err
	}
	if parent.Spec.Access == string(broker.AccessWrite) && v.Spec.Retries != 0 {
		return brokercp.ToolVariant{}, fmt.Errorf("%w: variant of write tool cannot configure retries", brokercp.ErrToolInvalid)
	}
	if v.Spec.CacheSeconds > 0 && parent.Spec.Access != string(broker.AccessRead) {
		return brokercp.ToolVariant{}, fmt.Errorf("%w: cacheSeconds is only valid for read tools", brokercp.ErrToolInvalid)
	}
	out, err := s.Store.PutVariant(ctx, v, actor, expectedVersion)
	if err != nil {
		return brokercp.ToolVariant{}, err
	}
	s.auditEvent(ctx, actor, "variant_put", v.Name, fmt.Sprintf("parent=%s/%s", v.Upstream, v.Downstream))
	s.sync()
	return out, nil
}

func (s *CatalogService) DeleteVariant(ctx context.Context, name, actor string, expectedVersion int64) error {
	if err := s.checkStore(); err != nil {
		return err
	}
	if err := s.Store.DeleteVariant(ctx, name, expectedVersion); err != nil {
		return err
	}
	s.auditEvent(ctx, actor, "variant_deleted", name, "deleted")
	s.sync()
	return nil
}

func (s *CatalogService) ListResources(ctx context.Context) ([]brokercp.ResourceRecord, error) {
	if err := s.checkStore(); err != nil {
		return nil, err
	}
	return s.Store.ListResources(ctx)
}

func (s *CatalogService) PutResource(ctx context.Context, r brokercp.ResourceRecord, actor string, expectedVersion int64) (brokercp.ResourceRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.ResourceRecord{}, err
	}
	out, err := s.Store.PutResource(ctx, r, actor, expectedVersion)
	if err != nil {
		return brokercp.ResourceRecord{}, err
	}
	s.sync()
	return out, nil
}

func (s *CatalogService) DeleteResource(ctx context.Context, name string, expectedVersion int64) error {
	if err := s.checkStore(); err != nil {
		return err
	}
	if err := s.Store.DeleteResource(ctx, name, expectedVersion); err != nil {
		return err
	}
	s.sync()
	return nil
}

func (s *CatalogService) ListPrompts(ctx context.Context) ([]brokercp.PromptRecord, error) {
	if err := s.checkStore(); err != nil {
		return nil, err
	}
	return s.Store.ListPrompts(ctx)
}

func (s *CatalogService) PutPrompt(ctx context.Context, p brokercp.PromptRecord, actor string, expectedVersion int64) (brokercp.PromptRecord, error) {
	if err := s.checkStore(); err != nil {
		return brokercp.PromptRecord{}, err
	}
	out, err := s.Store.PutPrompt(ctx, p, actor, expectedVersion)
	if err != nil {
		return brokercp.PromptRecord{}, err
	}
	s.sync()
	return out, nil
}

func (s *CatalogService) DeletePrompt(ctx context.Context, name string, expectedVersion int64) error {
	if err := s.checkStore(); err != nil {
		return err
	}
	if err := s.Store.DeletePrompt(ctx, name, expectedVersion); err != nil {
		return err
	}
	s.sync()
	return nil
}

func closedSchema(schema map[string]any) map[string]any {
	out := maps.Clone(schema)
	if out == nil {
		out = map[string]any{}
	}
	if out["type"] == nil {
		out["type"] = "object"
	}
	out["additionalProperties"] = false
	return out
}

// CompileBindings builds the immutable data-plane catalog from active tools,
// enabled variants, resources, and prompts in store.
func CompileBindings(ctx context.Context, store brokercp.CatalogStore, cfg controlplane.Config) (*binding.Index, error) {
	if store == nil {
		return binding.Compile(binding.Spec{Upstreams: upstreamSet(cfg.Upstreams)})
	}
	tools, err := store.ListTools(ctx, "", brokercp.ToolActive)
	if err != nil {
		return nil, err
	}
	variants, err := store.ListVariants(ctx, "", "")
	if err != nil {
		return nil, err
	}
	resources, err := store.ListResources(ctx)
	if err != nil {
		return nil, err
	}
	prompts, err := store.ListPrompts(ctx)
	if err != nil {
		return nil, err
	}

	variantsByParent := make(map[string][]brokercp.ToolVariant)
	for _, v := range variants {
		if v.Enabled {
			k := v.Upstream + "\x00" + v.Downstream
			variantsByParent[k] = append(variantsByParent[k], v)
		}
	}

	upstreams := upstreamSet(cfg.Upstreams)
	var compiledTools []binding.Tool
	for _, rec := range tools {
		if rec.ApprovedSHA256 == "" || !upstreams[rec.Upstream] {
			continue
		}
		compiledTools = append(compiledTools, toCatalogTool(rec, nil))
		for _, v := range variantsByParent[rec.Upstream+"\x00"+rec.Downstream] {
			compiledTools = append(compiledTools, toCatalogTool(rec, &v))
		}
	}

	var compiledResources []binding.Resource
	for _, r := range resources {
		if !r.Enabled || !upstreams[r.Upstream] {
			continue
		}
		compiledResources = append(compiledResources, binding.Resource{
			Name:        r.Name,
			Description: r.Spec.Description,
			Upstream:    r.Upstream,
			URITemplate: r.Spec.URITemplate,
			Allow:       slices.Clone(r.Spec.Allow),
			MaxBytes:    r.Spec.MaxBytes,
		})
	}

	var compiledPrompts []binding.Prompt
	for _, p := range prompts {
		if !p.Enabled || !upstreams[p.Upstream] {
			continue
		}
		compiledPrompts = append(compiledPrompts, binding.Prompt{
			Name:        p.Name,
			Description: p.Spec.Description,
			Upstream:    p.Upstream,
			Prompt:      p.Spec.Prompt,
		})
	}

	cat, err := binding.Compile(binding.Spec{
		Upstreams: upstreams,
		Tools:     compiledTools,
		Resources: compiledResources,
		Prompts:   compiledPrompts,
	})
	if err != nil {
		return nil, err
	}
	if err := MaterializeRoles(cat, cfg.Roles); err != nil {
		return nil, err
	}
	return cat, nil
}

func upstreamSet(upstreams map[string]controlplane.Upstream) map[string]bool {
	out := make(map[string]bool, len(upstreams))
	for name := range upstreams {
		out[name] = true
	}
	return out
}

func toCatalogTool(rec brokercp.ToolRecord, v *brokercp.ToolVariant) binding.Tool {
	desc := rec.ApprovedDescriptor.Description
	if desc == "" {
		desc = rec.Downstream
	}
	access := rec.Spec.Access
	if access == "" {
		access = string(broker.AccessRead)
	}
	impact := rec.Spec.Impact
	if access == string(broker.AccessWrite) && impact == "" {
		impact = fmt.Sprintf("Runs %s on %s", rec.Downstream, rec.Upstream)
	}
	t := binding.Tool{
		Name:         rec.ExposedName,
		Description:  desc,
		Upstream:     rec.Upstream,
		Tool:         rec.Downstream,
		Access:       access,
		Scope:        rec.Spec.Scope,
		ScopeArg:     rec.Spec.ScopeArg,
		Impact:       impact,
		Approval:     rec.Spec.Approval,
		SchemaSHA256: rec.ApprovedSHA256,
		SecretRef:    rec.Spec.SecretRef,
		Canonical:    rec.Spec.Canonical,
		DryRunTool:   rec.Spec.DryRunTool,
		DryRunArgs:   maps.Clone(rec.Spec.DryRunArgs),
		StatusTool:   rec.Spec.StatusTool,
		InputSchema:  closedSchema(rec.ApprovedDescriptor.InputSchema),
		ParamLocks:   maps.Clone(rec.Spec.ParamLocks),
		ContextArgs:  maps.Clone(rec.Spec.ContextArgs),
		Aliases:      slices.Clone(rec.Spec.Aliases),
		Keywords:     slices.Clone(rec.Spec.Keywords),
		Limits: binding.Limits{
			Timeout:      rec.Spec.Timeout,
			Retries:      rec.Spec.Retries,
			Concurrency:  rec.Spec.Concurrency,
			Rate:         rec.Spec.Rate,
			MaxBytes:     rec.Spec.MaxBytes,
			MaxLines:     rec.Spec.MaxLines,
			CacheSeconds: rec.Spec.CacheSeconds,
			MaxTokens:    rec.Spec.MaxTokens,
			RedactFields: slices.Clone(rec.Spec.RedactFields),
		},
	}
	if v != nil {
		if v.Spec.ExposedName != "" {
			t.Name = v.Spec.ExposedName
		} else {
			t.Name = v.Name
		}
		if len(v.Spec.ParamLocks) > 0 {
			t.ParamLocks = maps.Clone(v.Spec.ParamLocks)
		}
		if len(v.Spec.ContextArgs) > 0 {
			t.ContextArgs = maps.Clone(v.Spec.ContextArgs)
		}
		if v.Spec.SecretRef != "" {
			t.SecretRef = v.Spec.SecretRef
		}
		if len(v.Spec.Aliases) > 0 {
			t.Aliases = slices.Clone(v.Spec.Aliases)
		}
		if len(v.Spec.Keywords) > 0 {
			t.Keywords = slices.Clone(v.Spec.Keywords)
		}
		if v.Spec.Timeout > 0 {
			t.Limits.Timeout = v.Spec.Timeout
		}
		if v.Spec.Concurrency > 0 {
			t.Limits.Concurrency = v.Spec.Concurrency
		}
		if v.Spec.Rate > 0 {
			t.Limits.Rate = v.Spec.Rate
		}
		if v.Spec.MaxBytes > 0 {
			t.Limits.MaxBytes = v.Spec.MaxBytes
		}
		if v.Spec.MaxLines > 0 {
			t.Limits.MaxLines = v.Spec.MaxLines
		}
		if v.Spec.CacheSeconds > 0 {
			t.Limits.CacheSeconds = v.Spec.CacheSeconds
		}
		if v.Spec.MaxTokens > 0 {
			t.Limits.MaxTokens = v.Spec.MaxTokens
		}
		if len(v.Spec.RedactFields) > 0 {
			t.Limits.RedactFields = slices.Clone(v.Spec.RedactFields)
		}
	}
	return t
}

// ToolsFor builds the ToolsView for principal p.
// Requesters see only active tools they have role access to; admins and auditors
// see all tools in the catalog across all lifecycle states.
func ToolsFor(
	ctx context.Context,
	p broker.Principal,
	cfg *controlplane.Config,
	cat *binding.Index,
	store brokercp.CatalogStore,
) (brokercp.ToolsView, error) {
	if cfg == nil || cat == nil {
		return brokercp.ToolsView{}, errors.New("no configuration is serving")
	}
	canInspectAll := slices.Contains(p.SystemRoles, iam.RoleAdmin) || slices.Contains(p.SystemRoles, iam.RoleAuditor)
	view := brokercp.ToolsView{Tools: []brokercp.ToolView{}}

	if !canInspectAll || store == nil {
		for b := range cat.Each(binding.KindTool) {
			available := broker.Visible(b.Meta, p)
			if !available && !canInspectAll {
				continue
			}
			view.Tools = append(view.Tools, bindingToToolView(b, cfg, available))
		}
		return view, nil
	}

	records, err := store.ListTools(ctx, "", "")
	if err != nil {
		return brokercp.ToolsView{}, err
	}
	variants, err := store.ListVariants(ctx, "", "")
	if err != nil {
		return brokercp.ToolsView{}, err
	}
	variantCount := map[string]int{}
	for _, v := range variants {
		variantCount[v.Upstream+"\x00"+v.Downstream]++
	}

	for _, rec := range records {
		b, live := cat.Lookup(binding.KindTool, rec.ExposedName)
		available := live && broker.Visible(b.Meta, p)
		desc := rec.ApprovedDescriptor
		if desc.Name == "" {
			desc = rec.PendingDescriptor
		}
		var roles []string
		if live && b.Meta.Roles != nil {
			roles = b.Meta.Roles
		} else {
			roles = recordRoles(rec, cfg.Roles)
		}
		tool := brokercp.ToolView{
			Name:             rec.ExposedName,
			Upstream:         rec.Upstream,
			Downstream:       rec.Downstream,
			Protocol:         upstreamProtocol(cfg.Upstreams[rec.Upstream]),
			State:            rec.State,
			Description:      desc.Description,
			Access:           rec.Spec.Access,
			Scope:            rec.Spec.Scope,
			ScopeArg:         rec.Spec.ScopeArg,
			Impact:           rec.Spec.Impact,
			Approval:         rec.Spec.Approval,
			Aliases:          slices.Clone(rec.Spec.Aliases),
			Keywords:         slices.Clone(rec.Spec.Keywords),
			Roles:            roles,
			InputSchema:      desc.InputSchema,
			Available:        available,
			ApprovedSHA256:   rec.ApprovedSHA256,
			PendingSHA256:    rec.PendingSHA256,
			InjectionSignals: slices.Clone(rec.InjectionSignals),
			ApprovedBy:       rec.ApprovedBy,
			ApprovedAt:       rec.ApprovedAt,
			Version:          rec.Version,
			Timeout:          rec.Spec.Timeout,
			Retries:          rec.Spec.Retries,
			Concurrency:      rec.Spec.Concurrency,
			Rate:             rec.Spec.Rate,
			MaxBytes:         rec.Spec.MaxBytes,
			MaxLines:         rec.Spec.MaxLines,
			CacheSeconds:     rec.Spec.CacheSeconds,
			MaxTokens:        rec.Spec.MaxTokens,
			RedactFields:     slices.Clone(rec.Spec.RedactFields),
			Canonical:        rec.Spec.Canonical,
			SecretRef:        rec.Spec.SecretRef,
			DryRunTool:       rec.Spec.DryRunTool,
			DryRunArgs:       maps.Clone(rec.Spec.DryRunArgs),
			StatusTool:       rec.Spec.StatusTool,
			ParamLocks:       maps.Clone(rec.Spec.ParamLocks),
			ContextArgs:      maps.Clone(rec.Spec.ContextArgs),
			VariantCount:     variantCount[rec.Upstream+"\x00"+rec.Downstream],
		}
		view.Tools = append(view.Tools, tool)
	}
	return view, nil
}

func bindingToToolView(b binding.Binding, cfg *controlplane.Config, available bool) brokercp.ToolView {
	meta := b.Meta
	roles := meta.Roles
	if roles == nil {
		roles = []string{}
	}
	return brokercp.ToolView{
		Name:         meta.Name,
		Upstream:     meta.Connector,
		Downstream:   meta.Downstream,
		Protocol:     upstreamProtocol(cfg.Upstreams[meta.Connector]),
		State:        brokercp.ToolActive,
		Description:  meta.Description,
		Access:       string(meta.Access),
		Scope:        meta.Scope,
		ScopeArg:     meta.ScopeArg,
		Impact:       meta.Impact,
		Approval:     meta.Approval,
		Aliases:      slices.Clone(meta.Aliases),
		Keywords:     slices.Clone(meta.Keywords),
		Roles:        roles,
		InputSchema:  meta.InputSchema,
		Available:    available,
		Timeout:      b.Limits.Timeout,
		Retries:      b.Limits.Retries,
		Concurrency:  b.Limits.Concurrency,
		Rate:         b.Limits.Rate,
		MaxBytes:     b.Limits.MaxBytes,
		MaxLines:     b.Limits.MaxLines,
		CacheSeconds: b.Limits.CacheSeconds,
		MaxTokens:    b.Limits.MaxTokens,
		RedactFields: slices.Clone(b.Limits.RedactFields),
		SecretRef:    meta.SecretRef,
		DryRunTool:   meta.DryRunTool,
		DryRunArgs:   maps.Clone(meta.DryRunArgs),
		StatusTool:   meta.StatusTool,
		ParamLocks:   maps.Clone(meta.ParamLocks),
		ContextArgs:  maps.Clone(meta.ContextArgs),
	}
}

func upstreamProtocol(u controlplane.Upstream) string {
	switch u.Transport {
	case broker.TransportOpenAPI:
		return "openapi"
	case broker.TransportStdio:
		return "mcp-stdio"
	case broker.TransportHTTP:
		return "mcp-http"
	default:
		return string(u.Transport)
	}
}

func recordRoles(rec brokercp.ToolRecord, roles map[string]controlplane.Role) []string {
	if len(roles) == 0 {
		return []string{}
	}
	name := rec.ExposedName
	if name == "" {
		name = defaultExposedName(rec.Upstream, rec.Downstream)
	}
	access := broker.AccessLevel(rec.Spec.Access)
	if access == "" {
		access = broker.AccessRead
	}
	matched := Target{
		kind:      broker.KindTool,
		name:      name,
		raw:       rec.Downstream,
		access:    access,
		upstreams: []string{rec.Upstream},
	}.Roles(roles)
	if matched == nil {
		return []string{}
	}
	return matched
}
