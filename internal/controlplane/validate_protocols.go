package controlplane

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker/netguard"
)

func checkA2A(cfg *Config) error {
	if cfg.A2A == nil {
		return nil
	}
	if cfg.PublicURL != "" {
		u, err := url.Parse(cfg.PublicURL)
		if err != nil || !netguard.IsSecureURL(u) {
			return errors.New("publicUrl must be https (http only for localhost)")
		}
	}
	base := filepath.Dir(cfg.Path)
	for _, name := range slices.Sorted(maps.Keys(cfg.A2A.Agents)) {
		agent := cfg.A2A.Agents[name]
		u, err := url.Parse(agent.Endpoint)
		if err != nil || !netguard.IsSecureURL(u) {
			return fmt.Errorf("a2a.agents.%s.endpoint must be https (http only for localhost)", name)
		}
		if err := checkTLSPaths(base, "a2a.agents."+name+".tls", agent.TLS); err != nil {
			return err
		}
	}
	return nil
}

func checkLLM(cfg *Config) error {
	if cfg.LLM == nil {
		return nil
	}
	base := filepath.Dir(cfg.Path)
	for _, name := range slices.Sorted(maps.Keys(cfg.LLM.Providers)) {
		prov := cfg.LLM.Providers[name]
		u, err := url.Parse(prov.BaseURL)
		if err != nil || !netguard.IsSecureURL(u) {
			return fmt.Errorf("llm.providers.%s.baseUrl must be https (http only for localhost)", name)
		}
		if err := checkTLSPaths(base, "llm.providers."+name+".tls", prov.TLS); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.LLM.Routes)) {
		if err := ValidateLLMRoute(name, cfg.LLM.Routes[name], cfg.LLM.Providers); err != nil {
			return err
		}
	}
	return nil
}

// ValidateLLMRoute checks target fields and provider references.
func ValidateLLMRoute(name string, route LLMRoute, providers map[string]LLMProvider) error {
	if name == "" || len(route.Targets) == 0 {
		return errors.New("LLM route requires a name and targets")
	}
	for i, target := range route.Targets {
		if strings.TrimSpace(target.Model) == "" || target.Weight < 0 || target.Weight > 1000 ||
			target.Priority < 0 || target.Priority > 100 {
			return fmt.Errorf("llm.routes.%s.targets[%d] has an invalid model, weight or priority", name, i)
		}
		if _, ok := providers[target.Provider]; !ok {
			return fmt.Errorf("llm.routes.%s.targets[%d] references unknown provider %q", name, i, target.Provider)
		}
	}
	return nil
}
