package app

import (
	"context"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
)

const initPlaceholder = InitPlaceholder

// Init writes the configuration files into opts.Dir.
func Init(ctx context.Context, opts InitOptions) (InitResult, error) {
	if opts.DiscoverUpstream == nil {
		deps := discoverDeps()
		opts.DiscoverUpstream = func(ctx context.Context, name, endpoint string) ([]controlplane.ReviewedTool, error) {
			return manage.DiscoverUpstream(
				ctx,
				controlplane.Config{},
				name,
				controlplane.Upstream{Transport: broker.TransportHTTP, Endpoint: endpoint},
				[]controlplane.Rule{{Match: []string{"*"}}},
				nil,
				deps,
			)
		}
	}
	return initFiles(ctx, opts)
}
