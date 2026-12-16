package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/kochabx/airlock/internal/a2a"
	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/llm"
	"github.com/kochabx/airlock/internal/secrets"
	"github.com/kochabx/airlock/internal/controlplane/manage"
)

type secretLeaserAdapter struct {
	broker *secrets.Broker
}

func (s secretLeaserAdapter) Lease(
	ctx context.Context,
	principal broker.Principal,
	ref string,
) (broker.SecretLease, func(context.Context) error, error) {
	lease, err := s.broker.Lease(ctx, principal, ref)
	if err != nil {
		return broker.SecretLease{}, nil, err
	}
	return lease.SecretLease, lease.Release, nil
}

type forensicsAdapter struct {
	forensics *audit.Forensics
}

func (f forensicsAdapter) Record(traceID string, payload any) error {
	return f.forensics.Record(traceID, payload)
}

type dynamicScrubber struct {
	get func() protocol.ContentScrubber
}

func (d dynamicScrubber) ScrubText(ctx context.Context, opts protocol.TextScrubOptions, text string) (protocol.TextScrubResult, error) {
	return d.get().ScrubText(ctx, opts, text)
}

func (d dynamicScrubber) NewTextScrubber(ctx context.Context, opts protocol.TextScrubOptions) (protocol.TextScrubber, error) {
	return d.get().NewTextScrubber(ctx, opts)
}

func (d dynamicScrubber) NewStreamScrubber(ctx context.Context, opts protocol.TextScrubOptions) (protocol.StreamScrubber, error) {
	return d.get().NewStreamScrubber(ctx, opts)
}

func newA2AGateway(
	ctx context.Context,
	cfg controlplane.Config,
	gw *Gateway,
	sink broker.AuditSink,
	logger *slog.Logger,
) (*a2a.Gateway, error) {
	if cfg.A2A == nil {
		return nil, nil
	}
	agents := make(map[string]a2a.AgentConfig, len(cfg.A2A.Agents))
	for name, ac := range cfg.A2A.Agents {
		var ca, cert, key string
		if ac.TLS != nil {
			ca, cert, key = ac.TLS.CAFile, ac.TLS.CertFile, ac.TLS.KeyFile
		}
		agents[name] = a2a.AgentConfig{
			Endpoint:       ac.Endpoint,
			SecretRef:      ac.SecretRef,
			CAFile:         ca,
			CertFile:       cert,
			KeyFile:        key,
			Roles:          manage.A2ATarget(name, ac).Roles(cfg.Roles),
			Tenants:        ac.Tenants,
			Access:         broker.AccessLevel(ac.Access),
			Approval:       ac.Approval,
			Impact:         ac.Impact,
			PinnedCardHash: ac.PinnedCardHash,
			Timeout:        time.Duration(ac.TimeoutSeconds) * time.Second,
		}
	}
	a2aGW, err := a2a.NewGateway(a2a.Config{
		PublicURL:       cfg.A2APublicURL(),
		MaxHops:         cfg.A2A.MaxHops,
		CardPollSeconds: cfg.A2A.CardPollSeconds,
		Agents:          agents,
	})
	if err != nil {
		return nil, err
	}
	a2aGW.Policy = gw.Policy
	a2aGW.Scrub = dynamicScrubber{get: func() protocol.ContentScrubber { return gw.rt().calls.egress }}
	a2aGW.Secrets = secretLeaserAdapter{broker: gw.Secrets}
	a2aGW.Audit = sink
	a2aGW.Drift = gw.drift
	a2aGW.Logger = logger
	if foren, err := openForensics(cfg, gw); err != nil {
		return nil, err
	} else if foren != nil {
		a2aGW.Forensics = forensicsAdapter{forensics: foren}
	}
	if gw.Plans != nil {
		a2aGW.Plans = approval.Engine{Store: gw.Plans}
	}
	a2aGW.Start(ctx)
	return a2aGW, nil
}

func newLLMProxy(
	cfg controlplane.Config,
	gw *Gateway,
	sink broker.AuditSink,
	logger *slog.Logger,
) (*llm.Proxy, error) {
	if cfg.LLM == nil {
		return nil, nil
	}
	providers := make(map[string]llm.ProviderConfig, len(cfg.LLM.Providers))
	for name, pc := range cfg.LLM.Providers {
		var ca, cert, key string
		if pc.TLS != nil {
			ca, cert, key = pc.TLS.CAFile, pc.TLS.CertFile, pc.TLS.KeyFile
		}
		var maxFailures, cooldownSec, halfOpen int
		if pc.CircuitBreaker != nil {
			maxFailures = pc.CircuitBreaker.FailureThreshold
			cooldownSec = pc.CircuitBreaker.OpenSeconds
			halfOpen = pc.CircuitBreaker.HalfOpenMaxCalls
		}
		providers[name] = llm.ProviderConfig{
			Kind:             pc.Kind,
			BaseURL:          pc.BaseURL,
			SecretRef:        pc.SecretRef,
			CAFile:           ca,
			CertFile:         cert,
			KeyFile:          key,
			Sensitivity:      pc.Sensitivity,
			Timeout:          time.Duration(pc.TimeoutSeconds) * time.Second,
			MaxFailures:      maxFailures,
			Cooldown:         time.Duration(cooldownSec) * time.Second,
			HalfOpenMaxCalls: halfOpen,
		}
	}
	routes := make(map[string]llm.RouteConfig, len(cfg.LLM.Routes))
	for name, rc := range cfg.LLM.Routes {
		targets := make([]llm.TargetConfig, len(rc.Targets))
		for i, t := range rc.Targets {
			targets[i] = llm.TargetConfig{
				Provider: t.Provider,
				Model:    t.Model,
				Weight:   t.Weight,
				Priority: t.Priority,
			}
		}
		routes[name] = llm.RouteConfig{
			Targets: targets,
			Roles:   manage.LLMTarget(name, rc).Roles(cfg.Roles),
			Tenants: rc.Tenants,
		}
	}
	var counter broker.Counter
	if gw.store != nil && gw.store.Shared() {
		counter = gw.store.Counter
	}
	proxy, err := llm.NewProxy(llm.Config{
		DefaultRedactProfile: cfg.LLM.DefaultRedactProfile,
		Pseudonymize:         cfg.LLM.Pseudonymize,
		Providers:            providers,
		Routes:               routes,
		Quotas: llm.Quotas{
			RPMPerPrincipal:          cfg.LLM.Quotas.RPMPerPrincipal,
			TokensPerMinutePrincipal: cfg.LLM.Quotas.TokensPerMinutePrincipal,
			TokensPerMinuteTenant:    cfg.LLM.Quotas.TokensPerMinuteTenant,
		},
	}, counter)
	if err != nil {
		return nil, err
	}
	proxy.Policy = gw.Policy
	proxy.Scrub = dynamicScrubber{get: func() protocol.ContentScrubber { return gw.rt().calls.egress }}
	proxy.Secrets = secretLeaserAdapter{broker: gw.Secrets}
	proxy.Audit = sink
	proxy.Logger = logger
	if gw.store != nil {
		proxy.History = gw.store.History
	}
	if foren, err := openForensics(cfg, gw); err == nil && foren != nil {
		proxy.Forensics = forensicsAdapter{forensics: foren}
	} else if err != nil {
		return nil, err
	}
	return proxy, nil
}
