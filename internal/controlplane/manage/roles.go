package manage

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/dataplane/binding"
	"github.com/kochabx/airlock/internal/controlplane"
)

const auditTimeout = 5 * time.Second

// Capability pairs a Target with its materialized roles.
type Capability struct {
	Target
	roles []string
}

// Capabilities groups live role targets by kind ("tools", "resources", "prompts", "llmRoutes", "a2aAgents").
type Capabilities map[string][]Capability

// BuildCapabilities constructs Capabilities from live bindings and config.
func BuildCapabilities(bindings []binding.Binding, cfg *controlplane.Config) Capabilities {
	out := Capabilities{}
	for _, b := range bindings {
		key := b.Meta.Kind + "s"
		out[key] = append(out[key], Capability{BindingTarget(b), b.Meta.Roles})
	}
	if cfg != nil && cfg.LLM != nil {
		for _, name := range slices.Sorted(maps.Keys(cfg.LLM.Routes)) {
			target := LLMTarget(name, cfg.LLM.Routes[name])
			out["llmRoutes"] = append(out["llmRoutes"], Capability{target, target.Roles(cfg.Roles)})
		}
	}
	if cfg != nil && cfg.A2A != nil {
		for _, name := range slices.Sorted(maps.Keys(cfg.A2A.Agents)) {
			target := A2ATarget(name, cfg.A2A.Agents[name])
			out["a2aAgents"] = append(out["a2aAgents"], Capability{target, target.Roles(cfg.Roles)})
		}
	}
	return out
}

func emptyRolePreview() iam.RolePreview {
	out := iam.RolePreview{Matched: map[string][]iam.RoleMatch{}, Counts: map[string]int{}}
	for _, key := range []string{"tools", "resources", "prompts", "llmRoutes", "a2aAgents"} {
		out.Matched[key] = []iam.RoleMatch{}
		out.Counts[key] = 0
	}
	return out
}

// Preview computes which capabilities match predicate.
func (c Capabilities) Preview(matches func(Capability) bool) iam.RolePreview {
	out := emptyRolePreview()
	for key, group := range c {
		for _, t := range group {
			if matches(t) {
				out.Matched[key] = append(out.Matched[key], iam.RoleMatch{Name: t.name,
					Upstream: strings.Join(t.upstreams, ", "), Access: t.access})
			}
		}
		out.Counts[key] = len(out.Matched[key])
	}
	return out
}

// RolesService manages dynamic roles and computes capability previews.
type RolesService struct {
	Store       iam.RoleStore
	StaticRoles func() map[string]controlplane.Role
	Targets     func() Capabilities
	Audit       audit.Sink
	RequestSync func(reason string, kinds ...brokercp.PendingKind)
	Logger      *slog.Logger
}

// List returns merged static + dynamic roles with binding counts and live previews.
func (s *RolesService) List(ctx context.Context) ([]iam.RoleView, error) {
	var static map[string]controlplane.Role
	if s.StaticRoles != nil {
		static = s.StaticRoles()
	}
	dynamic, err := s.Store.List(ctx)
	if err != nil {
		return nil, err
	}
	counts, err := s.Store.BindingCounts(ctx)
	if err != nil {
		return nil, err
	}
	var targets Capabilities
	if s.Targets != nil {
		targets = s.Targets()
	}
	view := func(role iam.Role, shadowed bool) iam.RoleView {
		preview := emptyRolePreview()
		if role.Enabled && !shadowed {
			preview = targets.Preview(func(t Capability) bool { return slices.Contains(t.roles, role.Name) })
		}
		return iam.RoleView{Role: role, Shadowed: shadowed, BoundAccounts: counts[role.Name], RolePreview: preview}
	}
	out := make([]iam.RoleView, 0, len(static)+len(dynamic))
	for name, role := range static {
		out = append(out, view(iam.Role{Name: name, Description: role.Description, Enabled: role.Enabled,
			Permissions: role.Permissions, Source: "yaml"}, false))
	}
	for _, role := range dynamic {
		_, shadowed := static[role.Name]
		out = append(out, view(role, shadowed))
	}
	slices.SortStableFunc(out, func(a, b iam.RoleView) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// Get returns the effective role and computes its preview only.
func (s *RolesService) Get(ctx context.Context, name string) (iam.RoleView, error) {
	var role iam.Role
	if s.StaticRoles != nil {
		if configured, ok := s.StaticRoles()[name]; ok {
			role = iam.Role{Name: name, Description: configured.Description, Enabled: configured.Enabled,
				Permissions: configured.Permissions, Source: "yaml"}
		}
	}
	if role.Name == "" {
		var err error
		role, err = s.Store.Get(ctx, name)
		if err != nil {
			return iam.RoleView{}, err
		}
	}
	count, err := s.BoundCount(ctx, name)
	if err != nil {
		return iam.RoleView{}, err
	}
	preview := emptyRolePreview()
	if role.Enabled && s.Targets != nil {
		preview = s.Targets().Preview(func(t Capability) bool { return slices.Contains(t.roles, name) })
	}
	return iam.RoleView{Role: role, BoundAccounts: count, RolePreview: preview}, nil
}

// Preview evaluates permissions against live capabilities.
func (s *RolesService) Preview(permissions []iam.RolePermission) (iam.RolePreview, error) {
	if err := iam.ValidateRolePermissions(permissions); err != nil {
		return iam.RolePreview{}, err
	}
	var targets Capabilities
	if s.Targets != nil {
		targets = s.Targets()
	}
	return targets.Preview(func(t Capability) bool { return t.Matches(permissions) }), nil
}

// BoundCount returns the number of accounts currently bound to role name.
func (s *RolesService) BoundCount(ctx context.Context, name string) (int, error) {
	counts, err := s.Store.BindingCounts(ctx)
	if err != nil {
		return 0, err
	}
	return counts[name], nil
}

// Create creates a dynamic role unless its name collides with static configuration.
func (s *RolesService) Create(ctx context.Context, role iam.Role, actor string) (iam.Role, error) {
	return s.put(ctx, role.Name, role, actor, true)
}

// Update updates a dynamic role unless its name collides with static configuration.
func (s *RolesService) Update(ctx context.Context, name string, role iam.Role, actor string) (iam.Role, error) {
	if role.Name != "" && role.Name != name {
		return iam.Role{}, iam.ErrRoleInvalid
	}
	role.Name = name
	return s.put(ctx, name, role, actor, false)
}

func (s *RolesService) put(ctx context.Context, name string, role iam.Role, actor string, create bool) (iam.Role, error) {
	if s.StaticRoles != nil {
		if _, static := s.StaticRoles()[name]; static {
			return iam.Role{}, iam.ErrRoleConflict
		}
	}
	action := broker.OutcomeRoleUpdated
	var err error
	if create {
		action = broker.OutcomeRoleCreated
		role, err = s.Store.Create(ctx, role, actor)
	} else {
		role, err = s.Store.Update(ctx, role, actor)
	}
	if err == nil {
		s.changed(ctx, actor, action, name)
	}
	return role, err
}

// Delete removes a dynamic role unless its name is defined in static configuration.
func (s *RolesService) Delete(ctx context.Context, name string, force bool, actor string) error {
	if s.StaticRoles != nil {
		if _, static := s.StaticRoles()[name]; static {
			return iam.ErrRoleConflict
		}
	}
	if err := s.Store.Delete(ctx, name, force); err != nil {
		return err
	}
	s.changed(ctx, actor, broker.OutcomeRoleDeleted, name)
	return nil
}

func (s *RolesService) changed(ctx context.Context, actor, action, name string) {
	if s.RequestSync != nil {
		s.RequestSync(brokercp.DomainRoles, brokercp.PendingSync)
	}
	if s.Audit != nil {
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
		defer cancel()
		_ = s.Audit.Write(actx, audit.Event{
			Time: time.Now().UTC(), TraceID: uuid.NewV7().String(),
			Principal: actor, Agent: broker.AgentConsole, Tool: "role/" + name,
			Decision: broker.DecisionAllow, Result: action,
		})
	}
}
