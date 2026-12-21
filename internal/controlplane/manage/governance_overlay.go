package manage

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/controlplane"
)

// PolicyModules holds custom OPA Rego modules grouped by enforcement mode.
type PolicyModules struct {
	Enforce map[string]string
	Shadow  map[string]string
}

// GovernanceOverlay applies dynamic governance settings and named extensions from
// GovernanceStore onto the static YAML baseline.
type GovernanceOverlay struct {
	Store  brokercp.GovernanceStore
	Logger *slog.Logger
}

// Name implements cpservice.OverlayProvider.
func (o *GovernanceOverlay) Name() string { return brokercp.DomainGovernance }

// Revision implements cpservice.OverlayProvider.
func (o *GovernanceOverlay) Revision(ctx context.Context) (string, error) {
	if o == nil || o.Store == nil {
		return "", nil
	}
	return o.Store.Revision(ctx)
}

// Apply implements cpservice.OverlayProvider.
func (o *GovernanceOverlay) Apply(ctx context.Context, cfg controlplane.Config, _ bool) (controlplane.Config, string, error) {
	if o == nil || o.Store == nil {
		return cfg, "", nil
	}
	rev, err := o.Store.Revision(ctx)
	if err != nil {
		return cfg, "", fmt.Errorf("read governance revision: %w", err)
	}
	out := cfg

	if s, err := o.Store.GetSetting(ctx, brokercp.SettingEgress); err == nil {
		var eg controlplane.Egress
		if err := json.Unmarshal(s.Value, &eg, json.RejectUnknownMembers(true)); err != nil {
			return cfg, "", fmt.Errorf("decode egress setting: %w", err)
		}
		eg.AppliedVersion = s.Version
		out.Egress = eg
	} else if !errors.Is(err, brokercp.ErrGovernanceNotFound) {
		return cfg, "", fmt.Errorf("read egress setting: %w", err)
	}
	if s, err := o.Store.GetSetting(ctx, brokercp.SettingLimits); err == nil {
		var lim controlplane.Limits
		if err := json.Unmarshal(s.Value, &lim, json.RejectUnknownMembers(true)); err != nil {
			return cfg, "", fmt.Errorf("decode limits setting: %w", err)
		}
		out.Limits = lim
	} else if !errors.Is(err, brokercp.ErrGovernanceNotFound) {
		return cfg, "", fmt.Errorf("read limits setting: %w", err)
	}

	if err := o.applyRoutes(ctx, &out); err != nil {
		return cfg, "", err
	}
	if err := o.applyAgents(ctx, &out); err != nil {
		return cfg, "", err
	}
	if err := o.applyComposites(ctx, &out); err != nil {
		return cfg, "", err
	}

	return out, rev, nil
}

func (o *GovernanceOverlay) applyRoutes(ctx context.Context, out *controlplane.Config) error {
	routes, err := o.Store.ListLLMRoutes(ctx)
	if err != nil {
		return fmt.Errorf("list LLM routes: %w", err)
	}
	if len(routes) > 0 {
		if out.LLM == nil {
			out.LLM = &controlplane.LLM{Routes: map[string]controlplane.LLMRoute{}}
		} else {
			cp := *out.LLM
			cp.Routes = maps.Clone(cp.Routes)
			if cp.Routes == nil {
				cp.Routes = map[string]controlplane.LLMRoute{}
			}
			out.LLM = &cp
		}
		for _, r := range routes {
			if _, static := out.LLM.Routes[r.Name]; static {
				if o.Logger != nil {
					o.Logger.Warn("database LLM route shadowed by static configuration", "route", r.Name)
				}
				continue
			}
			var route controlplane.LLMRoute
			if err := json.Unmarshal(r.Spec, &route, json.RejectUnknownMembers(true)); err != nil {
				return fmt.Errorf("decode LLM route %q: %w", r.Name, err)
			}
			out.LLM.Routes[r.Name] = route
		}
	}
	return nil
}

func (o *GovernanceOverlay) applyAgents(ctx context.Context, out *controlplane.Config) error {
	agents, err := o.Store.ListA2AAgents(ctx)
	if err != nil {
		return fmt.Errorf("list A2A agents: %w", err)
	}
	if len(agents) > 0 {
		if out.A2A == nil {
			out.A2A = &controlplane.A2A{Agents: map[string]controlplane.A2AAgent{}}
		} else {
			cp := *out.A2A
			cp.Agents = maps.Clone(cp.Agents)
			if cp.Agents == nil {
				cp.Agents = map[string]controlplane.A2AAgent{}
			}
			out.A2A = &cp
		}
		for _, a := range agents {
			if _, static := out.A2A.Agents[a.Name]; static {
				if o.Logger != nil {
					o.Logger.Warn("database A2A agent shadowed by static configuration", "agent", a.Name)
				}
				continue
			}
			var ag controlplane.A2AAgent
			if err := json.Unmarshal(a.Spec, &ag, json.RejectUnknownMembers(true)); err != nil {
				return fmt.Errorf("decode A2A agent %q: %w", a.Name, err)
			}
			out.A2A.Agents[a.Name] = ag
		}
	}
	return nil
}

func (o *GovernanceOverlay) applyComposites(ctx context.Context, out *controlplane.Config) error {
	comps, err := o.Store.ListComposites(ctx)
	if err != nil {
		return fmt.Errorf("list composites: %w", err)
	}
	if len(comps) > 0 {
		out.Agent.Calls.Composites = slices.Clone(out.Agent.Calls.Composites)
		staticComps := make(map[string]bool, len(out.Agent.Calls.Composites))
		for _, existing := range out.Agent.Calls.Composites {
			staticComps[existing.Name] = true
		}
		for _, c := range comps {
			if staticComps[c.Name] {
				if o.Logger != nil {
					o.Logger.Warn("database composite shadowed by static configuration", "composite", c.Name)
				}
				continue
			}
			var comp protocol.Composite
			if err := json.Unmarshal(c.Spec, &comp, json.RejectUnknownMembers(true)); err != nil {
				return fmt.Errorf("decode composite %q: %w", c.Name, err)
			}
			comp.Name = c.Name
			staticComps[c.Name] = true
			out.Agent.Calls.Composites = append(out.Agent.Calls.Composites, comp)
		}
	}
	return nil
}

// ReadCustomPolicyModules loads enabled custom OPA Rego modules from store.
func ReadCustomPolicyModules(ctx context.Context, store brokercp.GovernanceStore) (PolicyModules, error) {
	if store == nil {
		return PolicyModules{}, nil
	}
	list, err := store.ListPolicies(ctx)
	if err != nil {
		return PolicyModules{}, err
	}
	out := PolicyModules{Enforce: map[string]string{}, Shadow: map[string]string{}}
	for _, p := range list {
		if !p.Enabled {
			continue
		}
		fileName := "db_" + p.Name + ".rego"
		if p.Mode == "shadow" {
			out.Shadow[fileName] = p.Rego
		} else {
			out.Enforce[fileName] = p.Rego
		}
	}
	return out, nil
}
