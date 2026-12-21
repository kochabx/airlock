package manage

import (
	"context"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
)

// OverlayProvider applies one dynamic control-plane domain (upstreams,
// governance, roles, etc.) on top of the static YAML baseline.
type OverlayProvider interface {
	Name() string
	Revision(ctx context.Context) (string, error)
	Apply(ctx context.Context, cfg controlplane.Config, starting bool) (controlplane.Config, string, error)
}

// OverlayPipeline runs ordered OverlayProviders against a static baseline
// and collects the resulting RevisionVector.
type OverlayPipeline struct {
	Providers []OverlayProvider
}

// Apply executes every configured provider in order and returns the overlaid
// configuration along with the revision vector.
func (p *OverlayPipeline) Apply(ctx context.Context, cfg controlplane.Config,
	starting bool) (controlplane.Config, brokercp.RevisionVector, error) {
	rev := make(brokercp.RevisionVector)
	if p == nil {
		return cfg, rev, nil
	}
	baseline := cfg
	cfg = controlplane.CloneConfig(cfg)
	var err error
	for _, prov := range p.Providers {
		if prov == nil {
			continue
		}
		var r string
		cfg, r, err = prov.Apply(ctx, cfg, starting)
		if err != nil {
			return cfg, rev, err
		}
		if r != "" {
			rev[prov.Name()] = r
		}
	}
	details := controlplane.BuildDetails(ctx)
	details.OverlayChanges, details.Revisions = controlplane.Diff(baseline, cfg), rev
	if err := controlplane.CheckChanges(nil, details.OverlayChanges); err != nil {
		return cfg, rev, err
	}
	err = controlplane.ValidateEffective(&cfg)
	return cfg, rev, err
}

// Revisions reads the current desired revision of every provider.
func (p *OverlayPipeline) Revisions(ctx context.Context) (brokercp.RevisionVector, error) {
	rev := make(brokercp.RevisionVector)
	if p == nil {
		return rev, nil
	}
	for _, prov := range p.Providers {
		if prov == nil {
			continue
		}
		r, err := prov.Revision(ctx)
		if err != nil {
			return rev, err
		}
		if r != "" {
			rev[prov.Name()] = r
		}
	}
	return rev, nil
}
