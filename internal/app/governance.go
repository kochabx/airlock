package app

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/egress"
	"github.com/kochabx/airlock/internal/policy"
	"github.com/kochabx/airlock/internal/storage/governance"
)

func (gw *Gateway) ensureGovernanceStore() error {
	if gw.store == nil || gw.store.Governance == nil {
		return broker.ErrGovernanceDisabled
	}
	return nil
}

func (gw *Gateway) applyGovernanceOverlay(ctx context.Context, cfg controlplane.Config) (controlplane.Config, string, error) {
	if gw.store == nil || gw.store.Governance == nil {
		return cfg, "", nil
	}
	rev, err := gw.store.Governance.Revision(ctx)
	if err != nil {
		return cfg, "", fmt.Errorf("read governance revision: %w", err)
	}
	out := cfg

	if s, err := gw.store.Governance.GetSetting(ctx, broker.SettingEgress); err == nil {
		var eg controlplane.Egress
		if err := json.Unmarshal(s.Value, &eg); err != nil {
			return cfg, "", fmt.Errorf("decode egress setting: %w", err)
		}
		out.Egress = eg
	} else if !errors.Is(err, broker.ErrGovernanceNotFound) {
		return cfg, "", fmt.Errorf("read egress setting: %w", err)
	}
	if s, err := gw.store.Governance.GetSetting(ctx, broker.SettingEnvironment); err == nil {
		var env string
		if err := json.Unmarshal(s.Value, &env); err != nil {
			return cfg, "", fmt.Errorf("decode environment setting: %w", err)
		}
		if env != "" {
			out.Environment = env
		}
	} else if !errors.Is(err, broker.ErrGovernanceNotFound) {
		return cfg, "", fmt.Errorf("read environment setting: %w", err)
	}
	if s, err := gw.store.Governance.GetSetting(ctx, broker.SettingLimits); err == nil {
		var lim controlplane.Limits
		if err := json.Unmarshal(s.Value, &lim); err != nil {
			return cfg, "", fmt.Errorf("decode limits setting: %w", err)
		}
		out.Limits = lim
	} else if !errors.Is(err, broker.ErrGovernanceNotFound) {
		return cfg, "", fmt.Errorf("read limits setting: %w", err)
	}

	routes, err := gw.store.Governance.ListLLMRoutes(ctx)
	if err != nil {
		return cfg, "", fmt.Errorf("list LLM routes: %w", err)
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
			var route controlplane.LLMRoute
			if err := json.Unmarshal(r.Spec, &route); err != nil {
				return cfg, "", fmt.Errorf("decode LLM route %q: %w", r.Name, err)
			}
			out.LLM.Routes[r.Name] = route
		}
	}

	agents, err := gw.store.Governance.ListA2AAgents(ctx)
	if err != nil {
		return cfg, "", fmt.Errorf("list A2A agents: %w", err)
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
			var ag controlplane.A2AAgent
			if err := json.Unmarshal(a.Spec, &ag); err != nil {
				return cfg, "", fmt.Errorf("decode A2A agent %q: %w", a.Name, err)
			}
			out.A2A.Agents[a.Name] = ag
		}
	}

	comps, err := gw.store.Governance.ListComposites(ctx)
	if err != nil {
		return cfg, "", fmt.Errorf("list composites: %w", err)
	}
	if len(comps) > 0 {
		out.Agent.Calls.Composites = slices.Clone(out.Agent.Calls.Composites)
		indexByName := make(map[string]int, len(out.Agent.Calls.Composites))
		for i, existing := range out.Agent.Calls.Composites {
			indexByName[existing.Name] = i
		}
		for _, c := range comps {
			var comp broker.Composite
			if err := json.Unmarshal(c.Spec, &comp); err != nil {
				return cfg, "", fmt.Errorf("decode composite %q: %w", c.Name, err)
			}
			comp.Name = c.Name
			if idx, ok := indexByName[c.Name]; ok {
				out.Agent.Calls.Composites[idx] = comp
			} else {
				indexByName[c.Name] = len(out.Agent.Calls.Composites)
				out.Agent.Calls.Composites = append(out.Agent.Calls.Composites, comp)
			}
		}
	}

	return out, rev, nil
}

func (gw *Gateway) reloadGovernance(ctx context.Context) error {
	gw.notifyPending(broker.PendingGovernance)
	if _, err := gw.Plane.Reload(ctx); err != nil {
		gw.logger.Warn("reload after governance change failed", "error", err)
		return err
	}
	return nil
}

func (gw *Gateway) listGovernanceAssets(ctx context.Context) ([]broker.AssetRecord, error) {
	if gw.store == nil || gw.store.Governance == nil {
		return nil, nil
	}
	return gw.store.Governance.ListAssets(ctx)
}

func (gw *Gateway) customPolicyModules(ctx context.Context) (enforce, shadow map[string]string, err error) {
	if gw.store == nil || gw.store.Governance == nil {
		return nil, nil, nil
	}
	list, err := gw.store.Governance.ListPolicies(ctx)
	if err != nil {
		return nil, nil, err
	}
	enforce = map[string]string{}
	shadow = map[string]string{}
	for _, p := range list {
		if !p.Enabled {
			continue
		}
		fileName := "db_" + p.Name + ".rego"
		if p.Mode == "shadow" {
			shadow[fileName] = p.Rego
		} else {
			enforce[fileName] = p.Rego
		}
	}
	return enforce, shadow, nil
}

type notifyDTO struct {
	ID        string   `json:"id,omitempty"`
	Type      string   `json:"type"`
	URLEnv    string   `json:"urlEnv,omitempty"`
	URL       string   `json:"url,omitempty"`
	HasURL    bool     `json:"hasUrl,omitempty"`
	SecretEnv string   `json:"secretEnv,omitempty"`
	Secret    string   `json:"secret,omitempty"`
	HasSecret bool     `json:"hasSecret,omitempty"`
	ChatID    string   `json:"chatId,omitempty"`
	Events    []string `json:"events,omitempty"`
}

type storedNotifyDTO struct {
	ID           string   `json:"id"`
	Type         string   `json:"type"`
	URLEnv       string   `json:"urlEnv,omitempty"`
	URLSealed    string   `json:"urlSealed,omitempty"`
	SecretEnv    string   `json:"secretEnv,omitempty"`
	SecretSealed string   `json:"secretSealed,omitempty"`
	ChatID       string   `json:"chatId,omitempty"`
	Events       []string `json:"events,omitempty"`
}

func (gw *Gateway) loadStoredNotify(ctx context.Context) ([]storedNotifyDTO, bool) {
	if gw.store == nil || gw.store.Governance == nil {
		return nil, false
	}
	items, version, err := gw.readStoredNotify(ctx)
	return items, err == nil && version > 0
}

func (gw *Gateway) readStoredNotify(ctx context.Context) ([]storedNotifyDTO, int64, error) {
	s, err := gw.store.Governance.GetSetting(ctx, broker.SettingNotify)
	if errors.Is(err, broker.ErrGovernanceNotFound) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var items []storedNotifyDTO
	if err := json.Unmarshal(s.Value, &items); err != nil {
		return nil, 0, fmt.Errorf("decode stored notifications: %w", err)
	}
	for i := range items {
		if items[i].ID == "" {
			items[i].ID = fmt.Sprintf("legacy-%d", i)
		}
	}
	return items, s.Version, nil
}

func (gw *Gateway) openNotifySecret(aadPrefix, id, envName, sealed string) (string, error) {
	if envName != "" {
		return controlplane.SecretFromEnv(envName).Reveal()
	}
	if sealed == "" {
		return "", nil
	}
	if gw.store == nil || gw.store.NotifySealer == nil {
		return "", fmt.Errorf("gateway secretKey is required to decrypt stored notify credential")
	}
	plain, err := gw.store.NotifySealer.Open(aadPrefix+id, sealed)
	if err != nil {
		return "", fmt.Errorf("decrypt notify credential: %w", err)
	}
	return string(plain), nil
}

func (gw *Gateway) buildNotifiersFromStored(items []storedNotifyDTO) ([]approval.Notifier, error) {
	var notifiers []approval.Notifier
	for _, item := range items {
		if item.Type == "telegram" {
			if item.SecretEnv == "" && item.SecretSealed == "" {
				return nil, fmt.Errorf("telegram requires bot token")
			}
			if strings.TrimSpace(item.ChatID) == "" {
				return nil, fmt.Errorf("telegram requires chatId")
			}
			secret, err := gw.openNotifySecret("notify:secret:", item.ID, item.SecretEnv, item.SecretSealed)
			if err != nil {
				return nil, err
			}
			url, err := gw.openNotifySecret("notify:url:", item.ID, item.URLEnv, item.URLSealed)
			if err != nil {
				return nil, err
			}
			notifiers = append(notifiers, approval.Webhook{
				Kind:   "telegram",
				URL:    url,
				Secret: secret,
				ChatID: strings.TrimSpace(item.ChatID),
				Events: item.Events,
				Client: gw.notifyClient,
			})
			continue
		}
		if item.URLEnv == "" && item.URLSealed == "" {
			return nil, fmt.Errorf("%s requires webhook URL", item.Type)
		}
		url, err := gw.openNotifySecret("notify:url:", item.ID, item.URLEnv, item.URLSealed)
		if err != nil {
			return nil, err
		}
		secret, err := gw.openNotifySecret("notify:secret:", item.ID, item.SecretEnv, item.SecretSealed)
		if err != nil {
			return nil, err
		}
		if secret != "" && (item.Type == "slack" || item.Type == "wecom") {
			return nil, fmt.Errorf("%s does not support signing secret", item.Type)
		}
		notifiers = append(notifiers, approval.Webhook{Kind: item.Type, URL: url, Events: item.Events, Secret: secret, Client: gw.notifyClient})
	}
	return notifiers, nil
}

func (gw *Gateway) buildNotifiers(targets []controlplane.Notify) ([]approval.Notifier, error) {
	var notifiers []approval.Notifier
	for _, n := range targets {
		if n.Type == "telegram" {
			if n.Secret.IsZero() {
				return nil, fmt.Errorf("telegram requires bot token secretEnv")
			}
			if strings.TrimSpace(n.ChatID) == "" {
				return nil, fmt.Errorf("telegram requires chatId")
			}
			secret, err := n.Secret.Reveal()
			if err != nil {
				return nil, err
			}
			url := ""
			if !n.URL.IsZero() {
				if url, err = n.URL.Reveal(); err != nil {
					return nil, err
				}
			}
			notifiers = append(notifiers, approval.Webhook{
				Kind:   "telegram",
				URL:    url,
				Secret: secret,
				ChatID: strings.TrimSpace(n.ChatID),
				Events: n.Events,
				Client: gw.notifyClient,
			})
			continue
		}
		if n.URL.IsZero() {
			return nil, fmt.Errorf("%s requires urlEnv", n.Type)
		}
		url, err := n.URL.Reveal()
		if err != nil {
			return nil, err
		}
		secret := ""
		if !n.Secret.IsZero() {
			if n.Type == "slack" || n.Type == "wecom" {
				return nil, fmt.Errorf("%s does not support signing secret", n.Type)
			}
			if secret, err = n.Secret.Reveal(); err != nil {
				return nil, err
			}
		}
		notifiers = append(notifiers, approval.Webhook{Kind: n.Type, URL: url, Events: n.Events, Secret: secret, Client: gw.notifyClient})
	}
	return notifiers, nil
}

func (gw *Gateway) refreshNotifiers(ctx context.Context) error {
	var (
		notifiers []approval.Notifier
		err       error
	)
	if items, ok := gw.loadStoredNotify(ctx); ok {
		notifiers, err = gw.buildNotifiersFromStored(items)
	} else {
		notifiers, err = gw.buildNotifiers(gw.cfg.Approval.Notify)
	}
	if err != nil {
		return err
	}
	if gw.lark != nil {
		notifiers = append(notifiers, gw.lark)
	}
	gw.dynNotifier.set(notifiers)
	return nil
}

// ---- Phase 2: Egress, Environment & Assets, Registry Templates, Limits ----

func (gw *Gateway) GetEgressConfig(ctx context.Context) (controlplane.Egress, error) {
	if gw.store != nil && gw.store.Governance != nil {
		if s, err := gw.store.Governance.GetSetting(ctx, broker.SettingEgress); err == nil {
			var eg controlplane.Egress
			if err := json.Unmarshal(s.Value, &eg); err == nil {
				return eg, nil
			}
		}
	}
	if rt := gw.rt(); rt != nil && rt.config != nil {
		return rt.config.Egress, nil
	}
	return gw.cfg.Egress, nil
}

func (gw *Gateway) UpdateEgressConfig(ctx context.Context, eg controlplane.Egress, actor string) (controlplane.Egress, error) {
	if err := gw.ensureGovernanceStore(); err != nil {
		return controlplane.Egress{}, err
	}
	version, err := gw.store.Governance.Version(ctx, governance.Settings, broker.SettingEgress)
	if err != nil {
		return controlplane.Egress{}, err
	}
	var custom []egress.CustomRule
	for _, r := range eg.CustomRules {
		custom = append(custom, egress.CustomRule{
			Name:    r.Name,
			Pattern: r.Pattern,
			Profile: r.Profile,
			Replace: r.Replace,
		})
	}
	if _, err := egress.NewTuning(custom, eg.AllowKeys); err != nil {
		return controlplane.Egress{}, fmt.Errorf("%w: %v", broker.ErrGovernanceInvalid, err)
	}
	raw, err := json.Marshal(eg)
	if err != nil {
		return controlplane.Egress{}, err
	}
	if _, err := gw.store.Governance.PutSetting(ctx, broker.SettingEgress, raw, actor, version); err != nil {
		return controlplane.Egress{}, err
	}
	if err := gw.reloadGovernance(ctx); err != nil {
		return controlplane.Egress{}, err
	}
	return eg, nil
}

func (gw *Gateway) PreviewEgress(_ context.Context, text string) broker.EgressPreviewResult {
	scrubbed := gw.scrubLine(text)
	return broker.EgressPreviewResult{Scrubbed: scrubbed, Changed: scrubbed != text}
}

func (gw *Gateway) GetEnvironment(ctx context.Context) (string, error) {
	if gw.store != nil && gw.store.Governance != nil {
		if s, err := gw.store.Governance.GetSetting(ctx, broker.SettingEnvironment); err == nil {
			var env string
			if err := json.Unmarshal(s.Value, &env); err == nil && env != "" {
				return env, nil
			}
		}
	}
	return gw.cfg.Environment, nil
}

func (gw *Gateway) UpdateEnvironment(ctx context.Context, env, actor string) (string, error) {
	if err := gw.ensureGovernanceStore(); err != nil {
		return "", err
	}
	version, err := gw.store.Governance.Version(ctx, governance.Settings, broker.SettingEnvironment)
	if err != nil {
		return "", err
	}
	if env == "" {
		return "", fmt.Errorf("%w: environment cannot be empty", broker.ErrGovernanceInvalid)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	if _, err := gw.store.Governance.PutSetting(ctx, broker.SettingEnvironment, raw, actor, version); err != nil {
		return "", err
	}
	if err := gw.reloadGovernance(ctx); err != nil {
		return "", err
	}
	return env, nil
}

func (gw *Gateway) ListAssets(ctx context.Context) ([]broker.AssetRecord, error) {
	if err := gw.ensureGovernanceStore(); err != nil {
		return nil, err
	}
	return gw.store.Governance.ListAssets(ctx)
}

func (gw *Gateway) PutAsset(ctx context.Context, rec broker.AssetRecord, actor string) error {
	if err := gw.ensureGovernanceStore(); err != nil {
		return err
	}
	if rec.Name == "" || rec.Environment == "" {
		return fmt.Errorf("%w: asset name and environment are required", broker.ErrGovernanceInvalid)
	}
	version := rec.Version
	if version == 0 {
		var err error
		version, err = gw.store.Governance.Version(ctx, governance.Assets, rec.Name)
		if err != nil {
			return err
		}
	}
	if err := gw.store.Governance.PutAsset(ctx, rec, actor, version); err != nil {
		return err
	}
	return gw.reloadGovernance(ctx)
}

func (gw *Gateway) DeleteAsset(ctx context.Context, name, _ string) error {
	if err := gw.ensureGovernanceStore(); err != nil {
		return err
	}
	version, err := gw.store.Governance.Version(ctx, governance.Assets, name)
	if err != nil {
		return err
	}
	if err := gw.store.Governance.DeleteAsset(ctx, name, version); err != nil {
		return err
	}
	return gw.reloadGovernance(ctx)
}

func (gw *Gateway) GetLimits(ctx context.Context) (controlplane.Limits, error) {
	if gw.store != nil && gw.store.Governance != nil {
		if s, err := gw.store.Governance.GetSetting(ctx, broker.SettingLimits); err == nil {
			var lim controlplane.Limits
			if err := json.Unmarshal(s.Value, &lim); err == nil {
				return lim, nil
			}
		}
	}
	if rt := gw.rt(); rt != nil && rt.config != nil {
		return rt.config.Limits, nil
	}
	return gw.cfg.Limits, nil
}

func (gw *Gateway) UpdateLimits(ctx context.Context, lim controlplane.Limits, actor string) (controlplane.Limits, error) {
	if err := gw.ensureGovernanceStore(); err != nil {
		return controlplane.Limits{}, err
	}
	version, err := gw.store.Governance.Version(ctx, governance.Settings, broker.SettingLimits)
	if err != nil {
		return controlplane.Limits{}, err
	}
	if lim.PerPrincipal < 0 || lim.PerTenant < 0 || lim.Global < 0 || lim.MaxCallsPerSession < 0 || lim.RepeatFailureLimit < 0 {
		return controlplane.Limits{}, fmt.Errorf("%w: limits cannot be negative", broker.ErrGovernanceInvalid)
	}
	raw, err := json.Marshal(lim)
	if err != nil {
		return controlplane.Limits{}, err
	}
	if _, err := gw.store.Governance.PutSetting(ctx, broker.SettingLimits, raw, actor, version); err != nil {
		return controlplane.Limits{}, err
	}
	if err := gw.reloadGovernance(ctx); err != nil {
		return controlplane.Limits{}, err
	}
	return lim, nil
}

// ---- Phase 3: LLM Routes, A2A Agents, Composites, Notify, Custom OPA Policies ----

func (gw *Gateway) ListLLMRoutes(ctx context.Context) ([]broker.NamedJSONRecord, error) {
	if err := gw.ensureGovernanceStore(); err != nil {
		return nil, err
	}
	return gw.store.Governance.ListLLMRoutes(ctx)
}

func (gw *Gateway) PutLLMRoute(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	if err := gw.ensureGovernanceStore(); err != nil {
		return err
	}
	version, err := gw.store.Governance.Version(ctx, governance.LLMRoutes, name)
	if err != nil {
		return err
	}
	var r controlplane.LLMRoute
	if err := json.Unmarshal(spec, &r, json.RejectUnknownMembers(true)); err != nil || name == "" || len(r.Targets) == 0 {
		return fmt.Errorf("%w: invalid LLM route", broker.ErrGovernanceInvalid)
	}
	for _, t := range r.Targets {
		if t.Provider == "" || t.Weight < 0 {
			return fmt.Errorf("%w: invalid LLM route target", broker.ErrGovernanceInvalid)
		}
		if llmCfg := gw.cfg.LLM; llmCfg != nil {
			if _, ok := llmCfg.Providers[t.Provider]; !ok {
				return fmt.Errorf("%w: unknown LLM provider %q", broker.ErrGovernanceInvalid, t.Provider)
			}
		}
	}
	if err := gw.store.Governance.PutLLMRoute(ctx, name, spec, actor, version); err != nil {
		return err
	}
	return gw.reloadGovernance(ctx)
}

func (gw *Gateway) DeleteLLMRoute(ctx context.Context, name, _ string) error {
	if err := gw.ensureGovernanceStore(); err != nil {
		return err
	}
	version, err := gw.store.Governance.Version(ctx, governance.LLMRoutes, name)
	if err != nil {
		return err
	}
	if err := gw.store.Governance.DeleteLLMRoute(ctx, name, version); err != nil {
		return err
	}
	return gw.reloadGovernance(ctx)
}

func (gw *Gateway) ListA2AAgents(ctx context.Context) ([]broker.NamedJSONRecord, error) {
	if err := gw.ensureGovernanceStore(); err != nil {
		return nil, err
	}
	return gw.store.Governance.ListA2AAgents(ctx)
}

func (gw *Gateway) PutA2AAgent(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	if err := gw.ensureGovernanceStore(); err != nil {
		return err
	}
	version, err := gw.store.Governance.Version(ctx, governance.A2AAgents, name)
	if err != nil {
		return err
	}
	var a controlplane.A2AAgent
	if err := json.Unmarshal(spec, &a, json.RejectUnknownMembers(true)); err != nil || name == "" || a.Endpoint == "" {
		return fmt.Errorf("%w: invalid A2A agent", broker.ErrGovernanceInvalid)
	}
	if u, err := url.Parse(a.Endpoint); err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !controlplane.Loopback(u.Hostname()))) {
		return fmt.Errorf("%w: A2A agent endpoint must be https (http only for loopback)", broker.ErrGovernanceInvalid)
	}
	if a.TLS != nil && (a.TLS.CAFile != "" || a.TLS.CertFile != "" || a.TLS.KeyFile != "") {
		return fmt.Errorf("%w: dynamic A2A agents cannot configure host TLS file paths", broker.ErrGovernanceInvalid)
	}
	if err := gw.store.Governance.PutA2AAgent(ctx, name, spec, actor, version); err != nil {
		return err
	}
	return gw.reloadGovernance(ctx)
}

func (gw *Gateway) DeleteA2AAgent(ctx context.Context, name, _ string) error {
	if err := gw.ensureGovernanceStore(); err != nil {
		return err
	}
	version, err := gw.store.Governance.Version(ctx, governance.A2AAgents, name)
	if err != nil {
		return err
	}
	if err := gw.store.Governance.DeleteA2AAgent(ctx, name, version); err != nil {
		return err
	}
	return gw.reloadGovernance(ctx)
}

func (gw *Gateway) ListComposites(ctx context.Context) ([]broker.NamedJSONRecord, error) {
	if err := gw.ensureGovernanceStore(); err != nil {
		return nil, err
	}
	return gw.store.Governance.ListComposites(ctx)
}

func (gw *Gateway) PutComposite(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	if err := gw.ensureGovernanceStore(); err != nil {
		return err
	}
	version, err := gw.store.Governance.Version(ctx, governance.Composites, name)
	if err != nil {
		return err
	}
	var c broker.Composite
	if err := json.Unmarshal(spec, &c, json.RejectUnknownMembers(true)); err != nil || name == "" || len(c.Steps) == 0 {
		return fmt.Errorf("%w: invalid composite tool", broker.ErrGovernanceInvalid)
	}
	c.Name = name
	tools := map[string]broker.AccessLevel{}
	if rt := gw.rt(); rt != nil && rt.config != nil {
		for _, t := range rt.config.Tools {
			tools[t.Name] = broker.AccessLevel(t.Access)
		}
	}
	if err := broker.ValidateComposites([]broker.Composite{c}, tools); err != nil {
		return fmt.Errorf("%w: %v", broker.ErrGovernanceInvalid, err)
	}
	if err := gw.store.Governance.PutComposite(ctx, name, spec, actor, version); err != nil {
		return err
	}
	return gw.reloadGovernance(ctx)
}

func (gw *Gateway) DeleteComposite(ctx context.Context, name, _ string) error {
	if err := gw.ensureGovernanceStore(); err != nil {
		return err
	}
	version, err := gw.store.Governance.Version(ctx, governance.Composites, name)
	if err != nil {
		return err
	}
	if err := gw.store.Governance.DeleteComposite(ctx, name, version); err != nil {
		return err
	}
	return gw.reloadGovernance(ctx)
}

func (gw *Gateway) GetNotifyDTOs(ctx context.Context) ([]notifyDTO, error) {
	if items, ok := gw.loadStoredNotify(ctx); ok {
		out := make([]notifyDTO, len(items))
		for i, item := range items {
			out[i] = notifyDTO{
				ID:        item.ID,
				Type:      item.Type,
				URLEnv:    item.URLEnv,
				HasURL:    item.URLSealed != "",
				SecretEnv: item.SecretEnv,
				HasSecret: item.SecretSealed != "",
				ChatID:    item.ChatID,
				Events:    item.Events,
			}
		}
		return out, nil
	}
	out := make([]notifyDTO, len(gw.cfg.Approval.Notify))
	for i, n := range gw.cfg.Approval.Notify {
		out[i] = notifyDTO{
			Type:      n.Type,
			URLEnv:    n.URL.Env(),
			SecretEnv: n.Secret.Env(),
			ChatID:    n.ChatID,
			Events:    n.Events,
		}
	}
	return out, nil
}

func (gw *Gateway) sealNotifyValue(aadPrefix, id, plain, envName string, keepExisting bool, prevSealed string) (string, string, error) {
	if envName = strings.TrimSpace(envName); envName != "" {
		return envName, "", nil
	}
	if plain = strings.TrimSpace(plain); plain != "" {
		if gw.store == nil || gw.store.NotifySealer == nil {
			return "", "", fmt.Errorf("%w: gateway secretKey is required for encrypted notify credentials", broker.ErrGovernanceInvalid)
		}
		sealed, err := gw.store.NotifySealer.Seal(aadPrefix+id, []byte(plain))
		if err != nil {
			return "", "", err
		}
		return "", sealed, nil
	}
	if keepExisting && prevSealed != "" {
		return "", prevSealed, nil
	}
	return "", "", nil
}

func (gw *Gateway) UpdateNotifyDTOs(ctx context.Context, dtos []notifyDTO, actor string) ([]notifyDTO, error) {
	if err := gw.ensureGovernanceStore(); err != nil {
		return nil, err
	}
	prevByID := map[string]storedNotifyDTO{}
	prev, version, err := gw.readStoredNotify(ctx)
	if err != nil {
		return nil, err
	}
	for _, item := range prev {
		prevByID[item.ID] = item
	}
	stored := make([]storedNotifyDTO, len(dtos))
	for i, d := range dtos {
		switch d.Type {
		case "webhook", "feishu", "lark", "dingtalk", "wecom", "slack", "telegram":
		default:
			return nil, fmt.Errorf("%w: unsupported notify type %q", broker.ErrGovernanceInvalid, d.Type)
		}
		if plainURL := strings.TrimSpace(d.URL); plainURL != "" {
			if u, err := url.Parse(plainURL); err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !controlplane.Loopback(u.Hostname()))) {
				return nil, fmt.Errorf("%w: notify webhook URL must be https (http only for loopback)", broker.ErrGovernanceInvalid)
			}
		}
		id := strings.TrimSpace(d.ID)
		if id == "" {
			id = uuid.NewV7().String()
		}
		prev := prevByID[id]
		urlEnv, urlSealed, err := gw.sealNotifyValue("notify:url:", id, d.URL, d.URLEnv, d.HasURL, prev.URLSealed)
		if err != nil {
			return nil, err
		}
		secEnv, secSealed, err := gw.sealNotifyValue("notify:secret:", id, d.Secret, d.SecretEnv, d.HasSecret, prev.SecretSealed)
		if err != nil {
			return nil, err
		}
		stored[i] = storedNotifyDTO{
			ID:           id,
			Type:         d.Type,
			URLEnv:       urlEnv,
			URLSealed:    urlSealed,
			SecretEnv:    secEnv,
			SecretSealed: secSealed,
			ChatID:       strings.TrimSpace(d.ChatID),
			Events:       d.Events,
		}
	}
	notifiers, err := gw.buildNotifiersFromStored(stored)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", broker.ErrGovernanceInvalid, err)
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		return nil, err
	}
	if _, err := gw.store.Governance.PutSetting(ctx, broker.SettingNotify, raw, actor, version); err != nil {
		return nil, err
	}
	if gw.lark != nil {
		notifiers = append(notifiers, gw.lark)
	}
	gw.dynNotifier.set(notifiers)
	if rev, err := gw.store.Governance.Revision(ctx); err == nil {
		gw.governanceRev.Store(rev)
	}
	gw.notifyPending(broker.PendingGovernance)
	out := make([]notifyDTO, len(stored))
	for i, item := range stored {
		out[i] = notifyDTO{
			ID:        item.ID,
			Type:      item.Type,
			URLEnv:    item.URLEnv,
			HasURL:    item.URLSealed != "",
			SecretEnv: item.SecretEnv,
			HasSecret: item.SecretSealed != "",
			ChatID:    item.ChatID,
			Events:    item.Events,
		}
	}
	return out, nil
}

func (gw *Gateway) TestNotify(ctx context.Context, msg string) broker.NotifyTestResult {
	if err := gw.refreshNotifiers(ctx); err != nil {
		return broker.NotifyTestResult{Errors: []string{err.Error()}}
	}
	targets := gw.dynNotifier.current()
	if msg == "" {
		msg = "Airlock test notification"
	}
	notice := approval.Notice{
		Event:   "test",
		Tool:    "airlock/test",
		Impact:  msg,
		Owner:   "console",
		Expires: time.Now().UTC().Add(5 * time.Minute),
	}
	res := broker.NotifyTestResult{}
	for _, t := range targets {
		if err := t.Notify(ctx, notice); err != nil {
			res.Errors = append(res.Errors, err.Error())
		} else {
			res.Sent++
		}
	}
	return res
}

func (gw *Gateway) ListCustomPolicies(ctx context.Context) ([]broker.CustomPolicyRecord, error) {
	if err := gw.ensureGovernanceStore(); err != nil {
		return nil, err
	}
	return gw.store.Governance.ListPolicies(ctx)
}

var (
	validCustomPolicyName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	regoPackageDecl       = regexp.MustCompile(`(?m)^\s*package\s+([A-Za-z0-9_.]+)`)
)

func (gw *Gateway) PutCustomPolicy(ctx context.Context, rec broker.CustomPolicyRecord, actor string) (broker.CustomPolicyRecord, error) {
	if err := gw.ensureGovernanceStore(); err != nil {
		return broker.CustomPolicyRecord{}, err
	}
	if !validCustomPolicyName.MatchString(rec.Name) || strings.TrimSpace(rec.Rego) == "" {
		return broker.CustomPolicyRecord{}, fmt.Errorf("%w: invalid policy name or empty rego", broker.ErrGovernanceInvalid)
	}
	if rec.Mode != "" && rec.Mode != "enforce" && rec.Mode != "shadow" {
		return broker.CustomPolicyRecord{}, fmt.Errorf("%w: mode must be enforce or shadow", broker.ErrGovernanceInvalid)
	}
	pkgMatch := regoPackageDecl.FindStringSubmatch(rec.Rego)
	if len(pkgMatch) < 2 || !strings.HasPrefix(pkgMatch[1], "airlock.custom.") {
		return broker.CustomPolicyRecord{}, fmt.Errorf("%w: rego must declare a package under airlock.custom.*", broker.ErrGovernanceInvalid)
	}
	// Merge with existing active modules before committing to DB so conflicts fail pre-commit.
	src := policy.Source{Modules: map[string]string{}}
	if gw.cfg.Policy.Directory != "" {
		if dirSrc, err := policy.LoadDirectory(gw.cfg.Policy.Directory); err == nil {
			maps.Copy(src.Modules, dirSrc.Modules)
		}
	}
	existing, err := gw.store.Governance.ListPolicies(ctx)
	if err != nil {
		return broker.CustomPolicyRecord{}, err
	}
	for _, p := range existing {
		if p.Enabled && p.Name != rec.Name {
			src.Modules["db_"+p.Name+".rego"] = p.Rego
		}
	}
	src.Modules["db_"+rec.Name+".rego"] = rec.Rego
	if _, err := policy.Compile(ctx, nil, src); err != nil {
		return broker.CustomPolicyRecord{}, fmt.Errorf("%w: rego compile failed: %v", broker.ErrGovernanceInvalid, err)
	}
	if rec.TestRego != "" {
		tmpDir, err := os.MkdirTemp("", "airlock-policy-test-*")
		if err != nil {
			return broker.CustomPolicyRecord{}, err
		}
		defer func() { _ = os.RemoveAll(tmpDir) }()
		if err := os.WriteFile(filepath.Join(tmpDir, rec.Name+".rego"), []byte(rec.Rego), 0o600); err != nil {
			return broker.CustomPolicyRecord{}, err
		}
		if err := os.WriteFile(filepath.Join(tmpDir, rec.Name+"_test.rego"), []byte(rec.TestRego), 0o600); err != nil {
			return broker.CustomPolicyRecord{}, err
		}
		if _, err := policy.RunTests(ctx, tmpDir); err != nil {
			return broker.CustomPolicyRecord{}, fmt.Errorf("%w: rego tests failed: %v", broker.ErrGovernanceInvalid, err)
		}
	}
	saved, err := gw.store.Governance.PutPolicy(ctx, rec, actor)
	if err != nil {
		return broker.CustomPolicyRecord{}, err
	}
	if gw.loader != nil {
		if err := gw.loader.Load(ctx); err != nil {
			return broker.CustomPolicyRecord{}, fmt.Errorf("policy reload failed: %w", err)
		}
	}
	if rev, err := gw.store.Governance.Revision(ctx); err == nil {
		gw.governanceRev.Store(rev)
	}
	gw.notifyPending(broker.PendingGovernance)
	return saved, nil
}

func (gw *Gateway) DeleteCustomPolicy(ctx context.Context, name, _ string) error {
	if err := gw.ensureGovernanceStore(); err != nil {
		return err
	}
	version, err := gw.store.Governance.Version(ctx, governance.Policies, name)
	if err != nil {
		return err
	}
	if err := gw.store.Governance.DeletePolicy(ctx, name, version); err != nil {
		return err
	}
	if gw.loader != nil {
		if err := gw.loader.Load(ctx); err != nil {
			gw.logger.Warn("policy reload after custom policy delete failed", "error", err)
		}
	}
	if rev, err := gw.store.Governance.Revision(ctx); err == nil {
		gw.governanceRev.Store(rev)
	}
	gw.notifyPending(broker.PendingGovernance)
	return nil
}
