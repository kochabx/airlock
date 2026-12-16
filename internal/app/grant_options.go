package app

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/admin"
)

// grantOptions derives what principal may ask for in a JIT window from the
// configuration alone, so the console and gateway.request_access offer
// choices instead of free text and the desk can refuse anything else:
//
//   - environments: the gateway environment, routing targets and asset
//     environments, narrowed to the principal's allowed environments;
//   - upstreams: those behind the write tools the principal can see;
//   - scopes: per scope key when a visible write tool is scoped
//     (scope != "" && scope != "upstream"), the principal's limit for that
//     dimension, or, without one, any valid value with paramLocks values
//     as suggestions.
func (gw *Gateway) grantOptions(p broker.Principal) broker.GrantOptions {
	opts := broker.GrantOptions{Subject: p.Subject}
	if p.AccountKind == broker.AccountKindService || slices.Contains(gw.cfg.Approval.AlwaysReviewSubjects, p.Subject) {
		return opts
	}
	envs := []string{gw.cfg.Environment}
	envs = append(envs, gw.rt().calls.assetEnvs...)
	var upstreams []string
	suggested := map[string][]string{}
	scopedKeys := map[string]bool{}
	for _, b := range gw.rt().catalog.VisibleFor(p, broker.KindTool) {
		if b.Meta.Access != broker.AccessWrite {
			continue
		}
		upstreams = append(upstreams, b.Upstreams()...)
		if broker.IsScoped(b.Meta.Scope) {
			scopedKeys[b.Meta.Scope] = true
			arg := cmp.Or(b.Meta.ScopeArg, b.Meta.Scope)
			if val, ok := b.Meta.ParamLocks[arg].(string); ok {
				suggested[b.Meta.Scope] = append(suggested[b.Meta.Scope], val)
			}
		}
		if r := b.Meta.Route; r != nil {
			for _, target := range r.Targets {
				envs = append(envs, target.Environment)
			}
		}
	}
	for _, env := range unique(envs) {
		if len(p.AllowedEnvs) == 0 ||
			slices.ContainsFunc(p.AllowedEnvs, func(a string) bool { return strings.EqualFold(a, env) }) {
			opts.Environments = append(opts.Environments, env)
		}
	}
	opts.Upstreams = unique(upstreams)
	if len(scopedKeys) > 0 {
		opts.Scopes = make(map[string]broker.ScopeGrantOptions, len(scopedKeys))
		for key := range scopedKeys {
			allowed := p.AllowedScopes[key]
			if len(allowed) == 0 || slices.Contains(allowed, "*") {
				opts.Scopes[key] = broker.ScopeGrantOptions{Values: unique(suggested[key]), Open: true}
			} else {
				opts.Scopes[key] = broker.ScopeGrantOptions{Values: unique(allowed)}
			}
		}
	}
	return opts
}

// unique returns the non-empty values sorted and without duplicates.
func unique(values []string) []string {
	out := slices.DeleteFunc(slices.Clone(values), func(v string) bool { return v == "" })
	slices.Sort(out)
	return slices.Compact(out)
}

// userOptions combines the role directory with scopes from the serving catalog.
func (gw *Gateway) userOptions(ctx context.Context) (admin.UserOptions, error) {
	rt := gw.rt()
	roles := slices.AppendSeq([]string{}, maps.Keys(gw.currentStaticCfg().Roles))
	if gw.store != nil && gw.store.Roles != nil {
		dynamic, err := gw.store.Roles.List(ctx)
		if err != nil {
			return admin.UserOptions{}, err
		}
		for _, role := range dynamic {
			roles = append(roles, role.Name)
		}
	}
	envs := append([]string{gw.cfg.Environment}, rt.calls.assetEnvs...)
	scopes := map[string][]string{}
	roleScopes := map[string][]string{}
	for _, b := range rt.catalog.All(broker.KindTool) {
		if r := b.Route; r != nil {
			for _, target := range r.Targets {
				envs = append(envs, target.Environment)
			}
		}
		if broker.IsScoped(b.Scope) {
			if _, ok := scopes[b.Scope]; !ok {
				scopes[b.Scope] = nil
			}
			arg := cmp.Or(b.ScopeArg, b.Scope)
			if val, ok := b.ParamLocks[arg].(string); ok {
				scopes[b.Scope] = append(scopes[b.Scope], val)
			}
			for _, r := range b.Roles {
				roleScopes[r] = append(roleScopes[r], b.Scope)
			}
		}
	}
	if o := gw.cfg.OIDC; o != nil {
		for _, g := range o.Groups {
			envs = append(envs, g.Environments...)
			for key, vals := range g.Scopes {
				scopes[key] = append(scopes[key], vals...)
			}
		}
	}
	cleanScopes := make(map[string][]string, len(scopes))
	for key, vals := range scopes {
		cleaned := unique(slices.DeleteFunc(vals, func(v string) bool { return v == "*" }))
		if cleaned == nil {
			cleaned = []string{}
		}
		cleanScopes[key] = cleaned
	}
	cleanRoleScopes := make(map[string][]string, len(roleScopes))
	for role, keys := range roleScopes {
		cleanRoleScopes[role] = unique(keys)
	}
	return admin.UserOptions{
		Roles:        unique(roles),
		StaffRoles:   iam.StaffRoles,
		Environments: unique(envs),
		Scopes:       cleanScopes,
		RoleScopes:   cleanRoleScopes,
	}, nil
}
