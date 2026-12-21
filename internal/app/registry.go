package app

import (
	"context"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/ingress/admin"
)

// RegistryFor lists the live tools p may see; administrators and auditors also
// see discovered downstream tools that are pending review, rejected, or not yet
// exposed by an export rule.
func (gw *Gateway) RegistryFor(ctx context.Context, p broker.Principal) (admin.RegistryView, error) {
	rt := gw.rt()
	if rt == nil {
		return manage.RegistryFor(ctx, p, nil, nil, nil, gw.ToolReviews)
	}
	return manage.RegistryFor(ctx, p, rt.effectiveCfg, rt.catalog, rt.downstreams, gw.ToolReviews)
}
