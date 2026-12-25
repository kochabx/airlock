package initwizard

import (
	"context"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/dataplane/connector"
)

// Init writes the configuration files into opts.Dir.
func Init(ctx context.Context, opts InitOptions) (InitResult, error) {
	if opts.DiscoverUpstream == nil {
		opts.DiscoverUpstream = func(ctx context.Context, name, endpoint string) ([]broker.Descriptor, error) {
			source := connector.NewMCP(connector.Upstream{
				Transport: broker.TransportHTTP,
				Endpoint:  endpoint,
			})
			if err := source.Start(ctx); err != nil {
				return nil, err
			}
			defer func() { _ = source.Stop() }()
			return source.ListDescriptors(ctx)
		}
	}
	return initFiles(ctx, opts)
}
