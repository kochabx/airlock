package llm

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/netguard"
)

const defaultProviderTimeout = 60 * time.Second

type providerState struct {
	name    string
	cfg     ProviderConfig
	client  *http.Client
	timeout time.Duration
	breaker *broker.Breaker
}

// Router selects ordered candidate targets for a logical model route using
// priority tiers, weighted shuffling within a tier, and per-provider circuit
// breakers.
type Router struct {
	providers map[string]*providerState
	routes    map[string]RouteConfig
}

func NewRouter(cfg Config) (*Router, error) {
	providers := make(map[string]*providerState, len(cfg.Providers))
	for name, pc := range cfg.Providers {
		timeout := pc.Timeout
		if timeout <= 0 {
			timeout = defaultProviderTimeout
		}
		opts := netguard.TransportOptions{ResponseHeaderTimeout: timeout}
		if pc.CAFile != "" || pc.CertFile != "" || pc.KeyFile != "" {
			tlsCfg, err := broker.ClientTLS(pc.CAFile, pc.CertFile, pc.KeyFile)
			if err != nil {
				return nil, fmt.Errorf("llm provider %q tls: %w", name, err)
			}
			opts.TLS = tlsCfg
		}
		maxFail := pc.MaxFailures
		if maxFail == 0 {
			maxFail = 5
		}
		cooldown := int(pc.Cooldown.Seconds())
		if cooldown <= 0 {
			cooldown = 30
		}
		halfOpen := pc.HalfOpenMaxCalls
		if halfOpen <= 0 {
			halfOpen = 1
		}
		providers[name] = &providerState{
			name:    name,
			cfg:     pc,
			timeout: timeout,
			// No whole-request timeout: a stream may run long. Headers are
			// bounded by the transport, non-stream bodies by attempt.
			client: &http.Client{Transport: netguard.NewTransport(opts), CheckRedirect: netguard.NoRedirect},
			breaker: broker.NewBreaker(broker.BreakerSettings{
				FailureThreshold: maxFail,
				OpenSeconds:      cooldown,
				HalfOpenMaxCalls: halfOpen,
			}),
		}
	}
	return &Router{providers: providers, routes: cfg.Routes}, nil
}

func (r *Router) VisibleModels(p broker.Principal) []string {
	var models []string
	for name, route := range r.routes {
		meta := broker.BindingMeta{
			Kind:  broker.KindLLM,
			Name:  name,
			Roles: route.Roles,
		}
		if broker.Visible(meta, p) && (len(route.Tenants) == 0 || slices.Contains(route.Tenants, p.Tenant)) {
			models = append(models, name)
		}
	}
	slices.Sort(models)
	return models
}

// Candidates returns ordered targets for modelAlias, grouped by ascending
// Priority and weighted-shuffled within each priority tier.
func (r *Router) Candidates(modelAlias string, p broker.Principal) ([]TargetConfig, RouteConfig, bool) {
	route, ok := r.routes[modelAlias]
	if !ok {
		return nil, RouteConfig{}, false
	}
	meta := broker.BindingMeta{
		Kind:  broker.KindLLM,
		Name:  modelAlias,
		Roles: route.Roles,
	}
	if !broker.Visible(meta, p) || (len(route.Tenants) > 0 && !slices.Contains(route.Tenants, p.Tenant)) {
		return nil, RouteConfig{}, false
	}
	ordered := slices.Clone(route.Targets)
	slices.SortStableFunc(ordered, func(a, b TargetConfig) int {
		return cmp.Compare(a.Priority, b.Priority)
	})
	// Shuffle within each equal-priority tier biased by weight.
	for i := 0; i < len(ordered); {
		j := i + 1
		for j < len(ordered) && ordered[j].Priority == ordered[i].Priority {
			j++
		}
		weightedShuffle(ordered[i:j])
		i = j
	}
	return ordered, route, true
}

func weightedShuffle(tier []TargetConfig) {
	if len(tier) <= 1 {
		return
	}
	for i := 0; i < len(tier)-1; i++ {
		total := 0
		for k := i; k < len(tier); k++ {
			w := tier[k].Weight
			if w <= 0 {
				w = 1
			}
			total += w
		}
		pick := rand.IntN(total) //nolint:gosec // G404: weighted load-balancing selection, not security-sensitive
		acc := 0
		chosen := i
		for k := i; k < len(tier); k++ {
			w := tier[k].Weight
			if w <= 0 {
				w = 1
			}
			acc += w
			if pick < acc {
				chosen = k
				break
			}
		}
		tier[i], tier[chosen] = tier[chosen], tier[i]
	}
}
