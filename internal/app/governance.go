package app

import (
	"context"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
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
	if gw.manage.govSvc != nil {
		return gw.manage.govSvc.PrepareNotifiers(ctx)
	}
	return (&manage.GovernanceService{NotifyClient: gw.notifyClient}).PrepareNotifiersFor(ctx, gw.effectiveConfig().Approval.Notify)
}
