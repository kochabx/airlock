package app

import (
	"context"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/ingress/admin"
)

// ToolsFor lists the live tools p may see; administrators and auditors also
// see all discovered, drifted, disabled, and rejected tools in the binding.
func (gw *Gateway) ToolsFor(ctx context.Context, p broker.Principal) (admin.ToolsView, error) {
	rt := gw.rt()
	if rt == nil {
		return manage.ToolsFor(ctx, p, nil, nil, gw.Capabilities)
	}
	return manage.ToolsFor(ctx, p, rt.effectiveCfg, rt.index, gw.Capabilities)
}
