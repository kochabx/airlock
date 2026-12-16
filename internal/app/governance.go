package app

import (
	"context"
	"encoding/json/jsontext"

	"github.com/kochabx/airlock/internal/approval"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
)

type runtimePolicyModules = manage.PolicyModules
type notifyDTO = manage.NotifyDTO

type policyModulesKey struct{}

func (gw *Gateway) listGovernanceAssets(ctx context.Context) ([]brokercp.AssetRecord, error) {
	if gw.store == nil || gw.store.Governance == nil {
		return nil, nil
	}
	return gw.store.Governance.ListAssets(ctx)
}

func (gw *Gateway) customPolicyModules(ctx context.Context) (map[string]string, map[string]string, error) {
	modules, ok := ctx.Value(policyModulesKey{}).(runtimePolicyModules)
	if !ok {
		modules = gw.rt().policyModules
	}
	return modules.Enforce, modules.Shadow, nil
}

func (gw *Gateway) readCustomPolicyModules(ctx context.Context) (runtimePolicyModules, error) {
	if gw.store == nil || gw.store.Governance == nil {
		return runtimePolicyModules{}, nil
	}
	return manage.ReadCustomPolicyModules(ctx, gw.store.Governance)
}

func (gw *Gateway) prepareNotifiers(ctx context.Context) ([]approval.Notifier, error) {
	if gw.govSvc != nil {
		gw.govSvc.NotifyClient = gw.notifyClient
		return gw.govSvc.PrepareNotifiers(ctx)
	}
	return (&manage.GovernanceService{BootCfg: gw.cfg, NotifyClient: gw.notifyClient}).PrepareNotifiers(ctx)
}

func (gw *Gateway) GetEgressConfig(ctx context.Context) (controlplane.Egress, error) {
	return gw.govSvc.GetEgress(ctx)
}

func (gw *Gateway) UpdateEgressConfig(ctx context.Context, eg controlplane.Egress, actor string) (controlplane.Egress, error) {
	return gw.govSvc.UpdateEgress(ctx, eg, actor)
}

func (gw *Gateway) PreviewEgress(ctx context.Context, text string) brokercp.EgressPreviewResult {
	return gw.govSvc.PreviewEgress(ctx, text)
}

func (gw *Gateway) GetEnvironment(ctx context.Context) (string, error) {
	return gw.govSvc.GetEnvironment(ctx)
}

func (gw *Gateway) UpdateEnvironment(ctx context.Context, env, actor string) (string, error) {
	return gw.govSvc.UpdateEnvironment(ctx, env, actor)
}

func (gw *Gateway) ListAssets(ctx context.Context) ([]brokercp.AssetRecord, error) {
	return gw.govSvc.ListAssets(ctx)
}

func (gw *Gateway) PutAsset(ctx context.Context, rec brokercp.AssetRecord, actor string) error {
	return gw.govSvc.PutAsset(ctx, rec, actor)
}

func (gw *Gateway) DeleteAsset(ctx context.Context, name, actor string) error {
	return gw.govSvc.DeleteAsset(ctx, name, actor)
}

func (gw *Gateway) GetLimits(ctx context.Context) (controlplane.Limits, error) {
	return gw.govSvc.GetLimits(ctx)
}

func (gw *Gateway) UpdateLimits(ctx context.Context, lim controlplane.Limits, actor string) (controlplane.Limits, error) {
	return gw.govSvc.UpdateLimits(ctx, lim, actor)
}

func (gw *Gateway) ListLLMRoutes(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	return gw.govSvc.ListLLMRoutes(ctx)
}

func (gw *Gateway) PutLLMRoute(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	return gw.govSvc.PutLLMRoute(ctx, name, spec, actor)
}

func (gw *Gateway) DeleteLLMRoute(ctx context.Context, name, actor string) error {
	return gw.govSvc.DeleteLLMRoute(ctx, name, actor)
}

func (gw *Gateway) ListA2AAgents(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	return gw.govSvc.ListA2AAgents(ctx)
}

func (gw *Gateway) PutA2AAgent(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	return gw.govSvc.PutA2AAgent(ctx, name, spec, actor)
}

func (gw *Gateway) DeleteA2AAgent(ctx context.Context, name, actor string) error {
	return gw.govSvc.DeleteA2AAgent(ctx, name, actor)
}

func (gw *Gateway) ListComposites(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	return gw.govSvc.ListComposites(ctx)
}

func (gw *Gateway) PutComposite(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	return gw.govSvc.PutComposite(ctx, name, spec, actor)
}

func (gw *Gateway) DeleteComposite(ctx context.Context, name, actor string) error {
	return gw.govSvc.DeleteComposite(ctx, name, actor)
}

func (gw *Gateway) GetNotifyDTOs(ctx context.Context) ([]notifyDTO, error) {
	return gw.govSvc.GetNotifyDTOs(ctx)
}

func (gw *Gateway) UpdateNotifyDTOs(ctx context.Context, dtos []notifyDTO, actor string) ([]notifyDTO, error) {
	return gw.govSvc.UpdateNotifyDTOs(ctx, dtos, actor)
}

func (gw *Gateway) TestNotify(ctx context.Context, msg string) brokercp.NotifyTestResult {
	gw.govSvc.NotifyClient = gw.notifyClient
	return gw.govSvc.TestNotify(ctx, msg)
}

func (gw *Gateway) ListCustomPolicies(ctx context.Context) ([]brokercp.CustomPolicyRecord, error) {
	return gw.govSvc.ListCustomPolicies(ctx)
}

func (gw *Gateway) PutCustomPolicy(ctx context.Context, rec brokercp.CustomPolicyRecord, actor string) (brokercp.CustomPolicyRecord, error) {
	return gw.govSvc.PutCustomPolicy(ctx, rec, actor)
}

func (gw *Gateway) DeleteCustomPolicy(ctx context.Context, name, actor string) error {
	return gw.govSvc.DeleteCustomPolicy(ctx, name, actor)
}
