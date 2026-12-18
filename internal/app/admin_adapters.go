package app

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/dlp"
	"github.com/kochabx/airlock/internal/ingress/admin"
	"github.com/kochabx/airlock/internal/plugin"
)

// adminAPI exposes the control plane to the admin routes.
type adminAPI struct{ gw *Gateway }

// Snapshot is the read-only configuration view: names, targets and
// exposure rules, never credentials (only the names of secret references).
func (a adminAPI) Snapshot(context.Context) map[string]any {
	s := a.gw.Plane.Current()
	tools := []string{}
	exported := []map[string]any{}
	for _, b := range s.Value.catalog.All(broker.KindTool) {
		tools = append(tools, b.Name)
		item := map[string]any{
			"name":     b.Name,
			"upstream": b.Connector,
			"tool":     b.Downstream,
			"access":   b.Access,
			"scope":    b.Scope,
			"roles":    b.Roles,
			"approval": b.Approval,
		}
		if len(b.ParamLocks) > 0 {
			item["paramLocks"] = b.ParamLocks
		}
		exported = append(exported, item)
	}
	upstreams := []map[string]any{}
	for _, name := range slices.Sorted(maps.Keys(s.Value.upstreams)) {
		u := s.Value.upstreams[name]
		src := u.Source
		if src == "" {
			src = "yaml"
		}
		item := map[string]any{"name": name, "transport": u.Transport, "source": src}
		if u.Transport == broker.TransportStdio && u.Container != nil {
			item["image"] = u.Container.Image
		} else {
			item["endpoint"] = u.Endpoint
		}
		upstreams = append(upstreams, item)
	}
	plugins := []map[string]any{}
	if installed, err := plugin.ListInstalled(PluginSettings(a.gw.cfg.Plugins)); err == nil {
		for _, p := range installed {
			plugins = append(plugins, map[string]any{"name": p.Name, "kind": p.Kind, "enabled": p.Enabled})
		}
	}
	return map[string]any{
		"version":        s.Version,
		"loaded":         s.Loaded,
		"tools":          tools,
		"policy_version": a.gw.Policy.Version(),
		"upstreams":      upstreams,
		"exports":        exported,
		"plugins":        plugins,
	}
}

func (a adminAPI) Status(ctx context.Context) any { return a.gw.Status(ctx) }

func (a adminAPI) CachedStatus(ctx context.Context, maxAge time.Duration) any {
	return a.gw.CachedStatus(ctx, maxAge)
}

func (a adminAPI) ResumeUpstream(ctx context.Context, server string) error {
	return a.gw.ResumeUpstream(ctx, server)
}

func (a adminAPI) Sync(ctx context.Context, wait bool) (string, brokercp.SyncStatus, error) {
	gw := a.gw
	epochCtx, cancel := context.WithTimeout(ctx, pendingAnnounceTimeout)
	_, err := gw.store.SyncStatus.BumpEpoch(epochCtx)
	cancel()
	if err != nil {
		return "", brokercp.SyncStatus{}, fmt.Errorf("%w: %w", brokercp.ErrSyncUnavailable, err)
	}
	attempt := gw.requestSync("manual", brokercp.PendingSync)
	if wait {
		version, err := gw.waitSync(ctx, attempt)
		return version, brokercp.SyncStatus{}, err
	}
	return "", gw.syncStatus(ctx), nil
}

// exportDesk adapts the gateway's tool review to admin.ExportReview.
type exportDesk struct{ *Gateway }

type upstreamAPI struct {
	gw  *Gateway
	svc *manage.UpstreamsService
}

func (a upstreamAPI) Capabilities(ctx context.Context) brokercp.UpstreamCapabilities {
	return a.svc.Capabilities(ctx)
}

func (a upstreamAPI) List(ctx context.Context) ([]brokercp.UpstreamRecord, error) {
	return a.svc.List(ctx)
}

func (a upstreamAPI) Get(ctx context.Context, name string) (brokercp.UpstreamRecord, error) {
	return a.svc.Get(ctx, name)
}

func (a upstreamAPI) Create(ctx context.Context, req admin.UpstreamCreateRequest, actor string) (brokercp.UpstreamRecord, error) {
	u, err := manage.UnmarshalDynamicUpstream(req.Upstream, json.RejectUnknownMembers(true))
	if err != nil {
		return brokercp.UpstreamRecord{}, fmt.Errorf("%w: invalid upstream JSON: %v", brokercp.ErrUpstreamInvalid, err)
	}
	var rules []controlplane.Rule
	if len(req.Rules) > 0 {
		if err := json.Unmarshal(req.Rules, &rules, json.RejectUnknownMembers(true)); err != nil {
			return brokercp.UpstreamRecord{}, fmt.Errorf("%w: invalid rules JSON: %v", brokercp.ErrUpstreamInvalid, err)
		}
	}
	return a.svc.Create(ctx, req.Name, req.Enabled, u, rules, req.Secrets, actor)
}

func (a upstreamAPI) Update(ctx context.Context, name string, req admin.UpstreamUpdateRequest, actor string) (brokercp.UpstreamRecord, error) {
	u, err := manage.UnmarshalDynamicUpstream(req.Upstream, json.RejectUnknownMembers(true))
	if err != nil {
		return brokercp.UpstreamRecord{}, fmt.Errorf("%w: invalid upstream JSON: %v", brokercp.ErrUpstreamInvalid, err)
	}
	var rules []controlplane.Rule
	if len(req.Rules) > 0 {
		if err := json.Unmarshal(req.Rules, &rules, json.RejectUnknownMembers(true)); err != nil {
			return brokercp.UpstreamRecord{}, fmt.Errorf("%w: invalid rules JSON: %v", brokercp.ErrUpstreamInvalid, err)
		}
	}
	return a.svc.Update(ctx, name, req.Version, req.Enabled, u, rules, req.SecretAction, req.Secrets, req.SecretDeletes, actor)
}

func (a upstreamAPI) Delete(ctx context.Context, name, actor string) error {
	return a.svc.Delete(ctx, name, actor)
}

func (a upstreamAPI) Probe(ctx context.Context, name string) (brokercp.UpstreamProbeResult, error) {
	return a.gw.ProbeUpstream(ctx, name)
}

func (a upstreamAPI) Upgrade(ctx context.Context, name string, req admin.UpstreamUpgradeRequest, actor string) (brokercp.UpstreamRecord, error) {
	return a.svc.Upgrade(ctx, name, req.Image, actor)
}

func (a upstreamAPI) History(ctx context.Context, name string) ([]brokercp.UpstreamHistoryEntry, error) {
	return a.svc.ListHistory(ctx, name)
}

func (a upstreamAPI) Rollback(ctx context.Context, name string, req admin.UpstreamRollbackRequest, actor string) (brokercp.UpstreamRecord, error) {
	return a.svc.Rollback(ctx, name, req.Version, actor)
}

type governanceAPI struct {
	svc *manage.GovernanceService
	gw  *Gateway
}

func (a governanceAPI) ListEgressRules(ctx context.Context) (brokercp.EgressRuleList, error) {
	status := a.gw.syncStatus(ctx)
	if snapshot := a.gw.Plane.Current(); snapshot != nil && snapshot.Value != nil && snapshot.Value.calls != nil {
		return brokercp.EgressRuleList{
			BuiltinProfiles: dlp.BuiltinProfiles(),
			Rules:           snapshot.Value.calls.egress.Engine.RuleStatuses(),
			AppliedVersion:  snapshot.Value.config.Egress.AppliedVersion,
			SyncState:       status.State, SyncError: status.LastError,
		}, nil
	}
	return brokercp.EgressRuleList{}, brokercp.ErrGovernanceDisabled
}

func (a governanceAPI) GetEgress(ctx context.Context) (brokercp.EgressSettings, error) {
	return a.svc.GetEgress(ctx)
}

func (a governanceAPI) UpdateEgress(ctx context.Context, req brokercp.EgressSettings, actor string) (brokercp.EgressSettings, error) {
	var eg controlplane.Egress
	if req.Version == nil || *req.Version < 0 || req.Config.Kind() != '{' {
		return brokercp.EgressSettings{}, fmt.Errorf("%w: config and version are required", brokercp.ErrGovernanceInvalid)
	}
	if err := json.Unmarshal(req.Config, &eg, json.RejectUnknownMembers(true)); err != nil {
		return brokercp.EgressSettings{}, fmt.Errorf("%w: %v", brokercp.ErrGovernanceInvalid, err)
	}
	return a.svc.UpdateEgress(ctx, eg, actor, *req.Version)
}

func (a governanceAPI) PreviewEgress(ctx context.Context, req brokercp.EgressPreviewRequest) (brokercp.EgressPreviewResult, error) {
	return a.svc.PreviewEgress(ctx, req)
}

func (a governanceAPI) GetEnvironment(ctx context.Context) (string, error) {
	return a.svc.GetEnvironment(ctx)
}

func (a governanceAPI) UpdateEnvironment(ctx context.Context, env, actor string) (string, error) {
	return a.svc.UpdateEnvironment(ctx, env, actor)
}

func (a governanceAPI) ListAssets(ctx context.Context) ([]brokercp.AssetRecord, error) {
	return a.svc.ListAssets(ctx)
}

func (a governanceAPI) PutAsset(ctx context.Context, rec brokercp.AssetRecord, actor string) error {
	return a.svc.PutAsset(ctx, rec, actor)
}

func (a governanceAPI) DeleteAsset(ctx context.Context, name, actor string) error {
	return a.svc.DeleteAsset(ctx, name, actor)
}

func (a governanceAPI) GetLimits(ctx context.Context) (jsontext.Value, error) {
	v, err := a.svc.GetLimits(ctx)
	if err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

func (a governanceAPI) UpdateLimits(ctx context.Context, raw jsontext.Value, actor string) (jsontext.Value, error) {
	var lim controlplane.Limits
	if err := json.Unmarshal(raw, &lim, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %v", brokercp.ErrGovernanceInvalid, err)
	}
	out, err := a.svc.UpdateLimits(ctx, lim, actor)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

func (a governanceAPI) ListLLMRoutes(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	return a.svc.ListLLMRoutes(ctx)
}

func (a governanceAPI) PutLLMRoute(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	return a.svc.PutLLMRoute(ctx, name, spec, actor)
}

func (a governanceAPI) DeleteLLMRoute(ctx context.Context, name, actor string) error {
	return a.svc.DeleteLLMRoute(ctx, name, actor)
}

func (a governanceAPI) ListA2AAgents(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	return a.svc.ListA2AAgents(ctx)
}

func (a governanceAPI) PutA2AAgent(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	return a.svc.PutA2AAgent(ctx, name, spec, actor)
}

func (a governanceAPI) DeleteA2AAgent(ctx context.Context, name, actor string) error {
	return a.svc.DeleteA2AAgent(ctx, name, actor)
}

func (a governanceAPI) ListComposites(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	return a.svc.ListComposites(ctx)
}

func (a governanceAPI) PutComposite(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	return a.svc.PutComposite(ctx, name, spec, actor)
}

func (a governanceAPI) DeleteComposite(ctx context.Context, name, actor string) error {
	return a.svc.DeleteComposite(ctx, name, actor)
}

func (a governanceAPI) GetNotify(ctx context.Context) (jsontext.Value, error) {
	v, err := a.svc.GetNotifyDTOs(ctx)
	if err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

func (a governanceAPI) UpdateNotify(ctx context.Context, raw jsontext.Value, actor string) (jsontext.Value, error) {
	var dtos []notifyDTO
	if err := json.Unmarshal(raw, &dtos, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %v", brokercp.ErrGovernanceInvalid, err)
	}
	out, err := a.svc.UpdateNotifyDTOs(ctx, dtos, actor)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

func (a governanceAPI) TestNotify(ctx context.Context, msg string) brokercp.NotifyTestResult {
	return a.svc.TestNotify(ctx, msg)
}

func (a governanceAPI) ListPolicies(ctx context.Context) ([]brokercp.CustomPolicyRecord, error) {
	return a.svc.ListCustomPolicies(ctx)
}

func (a governanceAPI) PutPolicy(ctx context.Context, rec brokercp.CustomPolicyRecord, actor string) (brokercp.CustomPolicyRecord, error) {
	return a.svc.PutCustomPolicy(ctx, rec, actor)
}

func (a governanceAPI) DeletePolicy(ctx context.Context, name, actor string) error {
	return a.svc.DeleteCustomPolicy(ctx, name, actor)
}
