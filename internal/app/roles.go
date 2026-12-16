package app

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/ingress"

	"uuid"
)

func (gw *Gateway) applyRoleOverlay(ctx context.Context, cfg controlplane.Config) (controlplane.Config, string, error) {
	if gw.store == nil || gw.store.Roles == nil {
		return cfg, "", nil
	}
	rev, err := gw.store.Roles.Revision(ctx)
	if err != nil {
		return cfg, "", err
	}
	records, err := gw.store.Roles.List(ctx)
	if err != nil {
		return cfg, "", err
	}
	cfg.Roles = maps.Clone(cfg.Roles)
	if cfg.Roles == nil {
		cfg.Roles = map[string]controlplane.Role{}
	}
	for _, role := range records {
		if _, static := cfg.Roles[role.Name]; static {
			gw.logger.Warn("database role shadowed by static configuration", "role", role.Name)
			continue
		}
		cfg.Roles[role.Name] = controlplane.Role{Enabled: role.Enabled, Description: role.Description, Permissions: role.Permissions}
	}
	return cfg, rev, nil
}

type roleTarget struct {
	kind, name, raw string
	access          broker.AccessLevel
	upstreams       []string
	alternative     string // A logical route name can authorize all of its providers.
}

func bindingRoleTarget(b exports.Binding) roleTarget {
	return roleTarget{kind: b.Meta.Kind, name: b.Meta.Name, raw: b.DownstreamID, access: b.Meta.Access, upstreams: b.Upstreams()}
}

func (t roleTarget) matches(permissions []broker.RolePermission) bool {
	// A routed capability must be authorized for every selectable backend.
	// It is published as one capability and can fail over without another role check.
	return len(t.upstreams) > 0 && !slices.ContainsFunc(t.upstreams, func(upstream string) bool {
		return !slices.ContainsFunc(permissions, func(p broker.RolePermission) bool {
			return p.Allows(t.kind, upstream, t.access, t.name, t.raw) ||
				(t.alternative != "" && p.Allows(t.kind, t.alternative, t.access, t.name, t.raw))
		})
	})
}

func (t roleTarget) roles(roles map[string]controlplane.Role) []string {
	var out []string
	for name, role := range roles {
		if role.Enabled && t.matches(role.Permissions) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func llmRoleTarget(name string, route controlplane.LLMRoute) roleTarget {
	upstreams := make([]string, 0, len(route.Targets))
	for _, target := range route.Targets {
		upstreams = append(upstreams, target.Provider)
	}
	return roleTarget{kind: "llm", name: name, raw: name, access: broker.AccessRead, upstreams: unique(upstreams), alternative: name}
}

func a2aRoleTarget(name string, agent controlplane.A2AAgent) roleTarget {
	access := broker.AccessLevel(agent.Access)
	if access == "" {
		access = broker.AccessWrite
	}
	return roleTarget{kind: "a2a", name: name, raw: name, access: access, upstreams: []string{name}}
}

func materializeRoles(catalog *exports.Catalog, roles map[string]controlplane.Role) error {
	return catalog.AssignRoles(func(b exports.Binding) []string { return bindingRoleTarget(b).roles(roles) })
}

type roleAPI struct{ gw *Gateway }

func (a roleAPI) List(ctx context.Context) ([]broker.RoleView, error) {
	gw := a.gw
	rt := gw.rt()
	static := gw.currentStaticCfg().Roles
	dynamic, err := gw.store.Roles.List(ctx)
	if err != nil {
		return nil, err
	}
	counts, err := gw.store.Roles.BindingCounts(ctx)
	if err != nil {
		return nil, err
	}
	targets := roleTargets(rt)
	view := func(role broker.Role, shadowed bool) broker.RoleView {
		preview := emptyRolePreview()
		if role.Enabled && !shadowed {
			// Show the grants actually materialized in the serving generation.
			preview = targets.preview(func(t roleCapability) bool { return slices.Contains(t.roles, role.Name) })
		}
		return broker.RoleView{Role: role, Shadowed: shadowed, BoundAccounts: counts[role.Name], RolePreview: preview}
	}
	out := make([]broker.RoleView, 0, len(static)+len(dynamic))
	for name, role := range static {
		out = append(out, view(broker.Role{Name: name, Description: role.Description, Enabled: role.Enabled,
			Permissions: role.Permissions, Source: "yaml"}, false))
	}
	for _, role := range dynamic {
		_, shadowed := static[role.Name]
		out = append(out, view(role, shadowed))
	}
	slices.SortStableFunc(out, func(a, b broker.RoleView) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func (a roleAPI) Preview(permissions []broker.RolePermission) (broker.RolePreview, error) {
	if err := broker.ValidateRolePermissions(permissions); err != nil {
		return broker.RolePreview{}, err
	}
	return roleTargets(a.gw.rt()).preview(func(t roleCapability) bool { return t.matches(permissions) }), nil
}

type roleCapability struct {
	roleTarget
	roles []string
}

type roleCapabilities map[string][]roleCapability

func roleTargets(rt *runtime) roleCapabilities {
	out := roleCapabilities{}
	for _, b := range rt.bindings() {
		key := b.Meta.Kind + "s"
		out[key] = append(out[key], roleCapability{bindingRoleTarget(b), b.Meta.Roles})
	}
	cfg := rt.config
	if cfg != nil && cfg.LLM != nil {
		for _, name := range slices.Sorted(maps.Keys(cfg.LLM.Routes)) {
			target := llmRoleTarget(name, cfg.LLM.Routes[name])
			out["llmRoutes"] = append(out["llmRoutes"], roleCapability{target, target.roles(cfg.Roles)})
		}
	}
	if cfg != nil && cfg.A2A != nil {
		for _, name := range slices.Sorted(maps.Keys(cfg.A2A.Agents)) {
			target := a2aRoleTarget(name, cfg.A2A.Agents[name])
			out["a2aAgents"] = append(out["a2aAgents"], roleCapability{target, target.roles(cfg.Roles)})
		}
	}
	return out
}

func emptyRolePreview() broker.RolePreview {
	out := broker.RolePreview{Matched: map[string][]broker.RoleMatch{}, Counts: map[string]int{}}
	for _, key := range []string{"tools", "resources", "prompts", "llmRoutes", "a2aAgents"} {
		out.Matched[key] = []broker.RoleMatch{}
		out.Counts[key] = 0
	}
	return out
}

func (targets roleCapabilities) preview(matches func(roleCapability) bool) broker.RolePreview {
	out := emptyRolePreview()
	for key, group := range targets {
		for _, t := range group {
			if matches(t) {
				out.Matched[key] = append(out.Matched[key], broker.RoleMatch{Name: t.name, Upstream: strings.Join(t.upstreams, ", "), Access: t.access})
			}
		}
		out.Counts[key] = len(out.Matched[key])
	}
	return out
}

func (a roleAPI) Create(ctx context.Context, req ingress.RoleRequest, actor string) (broker.Role, error) {
	return a.put(ctx, req.Name, req, actor, true)
}

func (a roleAPI) Update(ctx context.Context, name string, req ingress.RoleRequest, actor string) (broker.Role, error) {
	if req.Name != "" && req.Name != name {
		return broker.Role{}, broker.ErrRoleInvalid
	}
	return a.put(ctx, name, req, actor, false)
}

func (a roleAPI) put(ctx context.Context, name string, req ingress.RoleRequest, actor string, create bool) (broker.Role, error) {
	if _, static := a.gw.currentStaticCfg().Roles[name]; static {
		return broker.Role{}, broker.ErrRoleConflict
	}
	record := broker.Role{Name: name, Description: req.Description, Enabled: req.Enabled, Permissions: req.Permissions, Version: req.Version}
	action := "role.update"
	var err error
	if create {
		action = "role.create"
		record, err = a.gw.store.Roles.Create(ctx, record, actor)
	} else {
		record, err = a.gw.store.Roles.Update(ctx, record, actor)
	}
	if err == nil {
		a.changed(ctx, actor, action, name)
	}
	return record, err
}

func (a roleAPI) Delete(ctx context.Context, name string, force bool, actor string) error {
	if _, static := a.gw.currentStaticCfg().Roles[name]; static {
		return broker.ErrRoleConflict
	}
	if err := a.gw.store.Roles.Delete(ctx, name, force); err != nil {
		return err
	}
	a.changed(ctx, actor, "role.delete", name)
	return nil
}

func (a roleAPI) changed(ctx context.Context, actor, action, name string) {
	gw := a.gw
	gw.requestSync("roles", broker.PendingSync)
	if gw.Audit != nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shortTimeout)
		defer cancel()
		_ = gw.Audit.Write(ctx, audit.Event{Time: time.Now().UTC(), TraceID: uuid.NewV7().String(),
			Principal: actor, Agent: broker.AgentConsole, Tool: "role/" + name, Decision: string(broker.DecisionAllow), Result: action})
	}
}
