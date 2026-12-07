package app

import (
	"context"
	"errors"
	"slices"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/ingress"
)

// RegistryFor lists the live tools and the onboarding templates p may see:
// tools p's roles allow (administrators see every tool, marked by whether
// they could call it themselves) and templates for p's roles.
func (gw *Gateway) RegistryFor(_ context.Context, p broker.Principal) (ingress.RegistryView, error) {
	rt := gw.rt()
	if rt == nil || rt.config == nil {
		return ingress.RegistryView{}, errors.New("no configuration is serving")
	}
	cfg := rt.config
	admin := slices.Contains(p.Roles, broker.RoleAdmin)
	view := ingress.RegistryView{Tools: []ingress.RegistryTool{}, Templates: []ingress.RegistryTemplate{}}
	for b := range rt.catalog.Each(exports.KindTool) {
		meta := b.Meta
		available := broker.Visible(meta, p)
		if !available && !admin {
			continue
		}
		tool := ingress.RegistryTool{
			Name: meta.Name, Description: meta.Description, Upstream: meta.Connector,
			Protocol: upstreamProtocol(cfg.Upstreams[meta.Connector]), Access: string(meta.Access), Scope: meta.Scope,
			Impact: meta.Impact, Approval: meta.Approval, Roles: meta.Roles, InputSchema: meta.InputSchema, Available: available,
		}
		if tool.Roles == nil {
			tool.Roles = []string{}
		}
		if cfg.Registry != nil {
			owner := cfg.Registry.Upstreams[meta.Connector]
			tool.Team, tool.Category = owner.Team, owner.Category
		}
		view.Tools = append(view.Tools, tool)
	}
	if cfg.Registry == nil {
		return view, nil
	}
	for _, t := range cfg.Registry.Templates {
		if len(t.Roles) > 0 && !admin && !slices.ContainsFunc(t.Roles, func(r string) bool { return slices.Contains(p.Roles, r) }) {
			continue
		}
		upstreams, rules, err := t.Snippets()
		if err != nil {
			return ingress.RegistryView{}, err
		}
		credentials := t.Credentials
		if credentials == nil {
			credentials = []string{}
		}
		view.Templates = append(view.Templates, ingress.RegistryTemplate{
			ID: t.ID, Title: t.Title, Category: t.Category, Protocol: t.Protocol, Risk: t.Risk, Team: t.Team,
			Description: t.Description, Docs: t.Docs, Credentials: credentials,
			UpstreamSnippet: upstreams, ExportsSnippet: rules, Policy: t.Policy,
		})
	}
	return view, nil
}

// upstreamProtocol names how an upstream is reached, for the catalog.
func upstreamProtocol(u controlplane.Upstream) string {
	if u.Transport == "" {
		return broker.TransportStdio
	}
	return u.Transport
}
