package app

import (
	"context"

	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/dataplane/binding"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/ingress/admin"
)

func materializeRoles(cat *binding.Index, roles map[string]controlplane.Role) error {
	return manage.MaterializeRoles(cat, roles)
}

type roleAPI struct{ gw *Gateway }

func (a roleAPI) List(ctx context.Context) ([]iam.RoleView, error) {
	return a.gw.manage.rolesSvc.List(ctx)
}

func (a roleAPI) Get(ctx context.Context, name string) (iam.RoleView, error) {
	return a.gw.manage.rolesSvc.Get(ctx, name)
}

func (a roleAPI) Preview(permissions []iam.RolePermission) (iam.RolePreview, error) {
	return a.gw.manage.rolesSvc.Preview(permissions)
}

func (a roleAPI) BoundCount(ctx context.Context, name string) (int, error) {
	return a.gw.manage.rolesSvc.BoundCount(ctx, name)
}

func (a roleAPI) Create(ctx context.Context, req admin.RoleRequest, actor string) (iam.Role, error) {
	return a.gw.manage.rolesSvc.Create(ctx, iam.Role{
		Name: req.Name, Description: req.Description, Enabled: req.Enabled,
		Permissions: req.Permissions, Version: req.Version,
	}, actor)
}

func (a roleAPI) Update(ctx context.Context, name string, req admin.RoleRequest, actor string) (iam.Role, error) {
	return a.gw.manage.rolesSvc.Update(ctx, name, iam.Role{
		Name: req.Name, Description: req.Description, Enabled: req.Enabled,
		Permissions: req.Permissions, Version: req.Version,
	}, actor)
}

func (a roleAPI) Delete(ctx context.Context, name string, force bool, actor string) error {
	return a.gw.manage.rolesSvc.Delete(ctx, name, force, actor)
}
