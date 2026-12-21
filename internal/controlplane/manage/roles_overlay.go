package manage

import (
	"context"
	"log/slog"
	"maps"
	"slices"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/exports"
)

// RolesOverlay applies dynamic business roles from RoleStore onto the static YAML baseline.
type RolesOverlay struct {
	Store  iam.RoleStore
	Logger *slog.Logger
}

// Name implements cpservice.OverlayProvider.
func (o *RolesOverlay) Name() string { return brokercp.DomainRoles }

// Revision implements cpservice.OverlayProvider.
func (o *RolesOverlay) Revision(ctx context.Context) (string, error) {
	if o == nil || o.Store == nil {
		return "", nil
	}
	return o.Store.Revision(ctx)
}

// Apply implements cpservice.OverlayProvider.
func (o *RolesOverlay) Apply(ctx context.Context, cfg controlplane.Config, _ bool) (controlplane.Config, string, error) {
	if o == nil || o.Store == nil {
		return cfg, "", nil
	}
	rev, err := o.Store.Revision(ctx)
	if err != nil {
		return cfg, "", err
	}
	records, err := o.Store.List(ctx)
	if err != nil {
		return cfg, "", err
	}
	cfg.Roles = maps.Clone(cfg.Roles)
	if cfg.Roles == nil {
		cfg.Roles = map[string]controlplane.Role{}
	}
	for _, role := range records {
		if _, static := cfg.Roles[role.Name]; static {
			if o.Logger != nil {
				o.Logger.Warn("database role shadowed by static configuration", "role", role.Name)
			}
			continue
		}
		cfg.Roles[role.Name] = controlplane.Role{
			Enabled:     role.Enabled,
			Description: role.Description,
			Permissions: role.Permissions,
		}
	}
	return cfg, rev, nil
}

// Target describes a capability or route for role-permission matching.
type Target struct {
	kind, name, raw string
	access          broker.AccessLevel
	upstreams       []string
	alternative     string // A logical route name can authorize all of its providers.
}

// BindingTarget builds a Target for an exported MCP binding.
func BindingTarget(b exports.Binding) Target {
	return Target{kind: b.Meta.Kind, name: b.Meta.Name, raw: b.DownstreamID, access: b.Meta.Access, upstreams: b.Upstreams()}
}

// Matches reports whether permissions grant access to t.
func (t Target) Matches(permissions []iam.RolePermission) bool {
	// A routed capability must be authorized for every selectable backend.
	// It is published as one capability and can fail over without another role check.
	return len(t.upstreams) > 0 && !slices.ContainsFunc(t.upstreams, func(upstream string) bool {
		return !slices.ContainsFunc(permissions, func(p iam.RolePermission) bool {
			return p.Allows(t.kind, upstream, t.access, t.name, t.raw) ||
				(t.alternative != "" && p.Allows(t.kind, t.alternative, t.access, t.name, t.raw))
		})
	})
}

// Roles returns sorted enabled role names matching t.
func (t Target) Roles(roles map[string]controlplane.Role) []string {
	var out []string
	for name, role := range roles {
		if role.Enabled && t.Matches(role.Permissions) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// LLMTarget builds a Target for an LLM route.
func LLMTarget(name string, route controlplane.LLMRoute) Target {
	upstreams := make([]string, 0, len(route.Targets))
	for _, target := range route.Targets {
		upstreams = append(upstreams, target.Provider)
	}
	return Target{kind: broker.KindLLM, name: name, raw: name, access: broker.AccessRead, upstreams: uniqueStrings(upstreams), alternative: name}
}

// A2ATarget builds a Target for an A2A agent.
func A2ATarget(name string, agent controlplane.A2AAgent) Target {
	access := broker.AccessLevel(agent.Access)
	if access == "" {
		access = broker.AccessWrite
	}
	return Target{kind: broker.KindA2ATask, name: name, raw: name, access: access, upstreams: []string{name}}
}

// MaterializeRoles assigns matching roles to every binding in catalog.
func MaterializeRoles(catalog *exports.Catalog, roles map[string]controlplane.Role) error {
	return catalog.AssignRoles(func(b exports.Binding) []string { return BindingTarget(b).Roles(roles) })
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
