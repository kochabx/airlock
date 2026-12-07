package app

import (
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/ingress"
)

// grantOptions derives what principal may ask for in a JIT window from the
// configuration alone, so the console and gateway.request_access offer
// choices instead of free text and the desk can refuse anything else:
//
//   - environments: the gateway environment, routing targets and asset
//     environments, narrowed to the principal's allowed environments;
//   - upstreams: those behind the write tools the principal can see;
//   - kubernetes: only when a visible write tool is namespace-scoped, the
//     principal's namespace limit, or, without one, any valid name with
//     namespaces pinned by paramLocks as suggestions.
func (gw *Gateway) grantOptions(p broker.Principal) broker.GrantOptions {
	opts := broker.GrantOptions{Subject: p.Subject}
	if p.AccountKind == broker.AccountKindService || slices.Contains(gw.cfg.Approval.AlwaysReviewSubjects, p.Subject) {
		return opts
	}
	envs := []string{gw.cfg.Environment}
	envs = append(envs, gw.rt().calls.assetEnvs...)
	var upstreams, suggested []string
	namespaced := false
	for _, b := range gw.rt().catalog.VisibleFor(p, broker.KindTool) {
		if b.Meta.Access != broker.AccessWrite {
			continue
		}
		upstreams = append(upstreams, b.Upstreams()...)
		namespaced = namespaced || b.Meta.Scope == broker.ScopeNamespace
		if r := b.Meta.Route; r != nil {
			for _, target := range r.Targets {
				envs = append(envs, target.Environment)
			}
		}
		if ns, ok := b.Meta.ParamLocks["namespace"].(string); ok {
			suggested = append(suggested, ns)
		}
	}
	for _, env := range unique(envs) {
		if len(p.AllowedEnvs) == 0 ||
			slices.ContainsFunc(p.AllowedEnvs, func(a string) bool { return strings.EqualFold(a, env) }) {
			opts.Environments = append(opts.Environments, env)
		}
	}
	opts.Upstreams = unique(upstreams)
	switch {
	case !namespaced:
	case len(p.AllowedNamespaces) == 0 || slices.Contains(p.AllowedNamespaces, "*"):
		opts.Kubernetes = &broker.KubernetesGrantOptions{Namespaces: unique(suggested), Open: true}
	default:
		opts.Kubernetes = &broker.KubernetesGrantOptions{Namespaces: unique(p.AllowedNamespaces)}
	}
	return opts
}

// unique returns the non-empty values sorted and without duplicates.
func unique(values []string) []string {
	out := slices.DeleteFunc(slices.Clone(values), func(v string) bool { return v == "" })
	slices.Sort(out)
	return slices.Compact(out)
}

// userOptions are the choices the console's user editor offers: the
// built-in roles and every role, environment and namespace the
// configuration mentions (exports, routes, assets, paramLocks, OIDC groups).
func (gw *Gateway) userOptions() ingress.UserOptions {
	roles := slices.Clone(broker.StaffRoles)
	envs := append([]string{gw.cfg.Environment}, gw.rt().calls.assetEnvs...)
	var namespaces []string
	for _, b := range gw.rt().catalog.All(broker.KindTool) {
		roles = append(roles, b.Roles...)
		if r := b.Route; r != nil {
			for _, target := range r.Targets {
				envs = append(envs, target.Environment)
			}
		}
		if ns, ok := b.ParamLocks["namespace"].(string); ok {
			namespaces = append(namespaces, ns)
		}
	}
	if o := gw.cfg.OIDC; o != nil {
		for _, g := range o.Groups {
			roles = append(roles, g.Roles...)
			envs = append(envs, g.Environments...)
			namespaces = append(namespaces, g.Namespaces...)
		}
	}
	return ingress.UserOptions{
		Roles:        unique(roles),
		StaffRoles:   broker.StaffRoles,
		Environments: unique(envs),
		Namespaces:   unique(slices.DeleteFunc(namespaces, func(v string) bool { return v == "*" })),
	}
}
