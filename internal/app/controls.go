package app

import (
	"context"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/dataplane/canonicalizer"
	"github.com/kochabx/airlock/internal/dataplane/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/dataplane/egress"
)

// callControls are the reloadable call controls of one runtime: the asset
// inventory, egress tuning and coarse limits. They are built with the
// runtime and swapped with it, so a call sees one consistent generation.
type callControls struct {
	egress egress.Processor
	quota  broker.Middleware
	loop   broker.Middleware
	// agentLoop is the agent loop guard (a pass-through when it is off).
	agentLoop broker.Middleware
	canonical broker.Middleware
	egressMW  broker.Middleware
}

// newControls builds the controls cfg asks for. It needs the stores, salts
// and post-call hooks, so it runs once those exist.
func (gw *Gateway) newControls(ctx context.Context, cfg controlplane.Config, postCall []egress.PostCallHook) (*callControls, string, error) {
	assets, err := gw.listGovernanceAssets(ctx)
	if err != nil {
		return nil, "", err
	}
	inventory, err := loadInventoryWithOverlay(ctx, cfg.AssetsFile, assets)
	if err != nil {
		return nil, "", err
	}
	engine, err := cfg.Egress.Compile()
	if err != nil {
		return nil, "", err
	}
	processor := egress.Processor{
		Observe:      observeResponses(cfg),
		Limits:       gw.limits,
		Hooks:        postCall,
		Salts:        gw.Salts,
		Engine:       engine,
		PseudonymTTL: cfg.Egress.PseudonymTTL(),
	}
	repeatLimit := cfg.Limits.RepeatFailureLimit
	agentLoop := broker.Middleware(func(next broker.Handler) broker.Handler { return next })
	if cfg.Limits.LoopGuard {
		repeatLimit = 0 // the agent loop guard counts repeated failures
		agentLoop = (&connector.AgentLoop{Traces: gw.store.LoopTraces, Limit: cfg.Limits.RepeatFailureLimit}).Middleware()
	}
	return &callControls{
		egress: processor,
		quota: connector.QuotaMiddleware(gw.store.Limiter, connector.Quotas{
			PerPrincipal: cfg.Limits.PerPrincipal,
			Global:       cfg.Limits.Global,
		}),
		loop: connector.LoopGuard(gw.store.Counter, connector.LoopLimits{
			MaxCallsPerSession: cfg.Limits.MaxCallsPerSession,
			RepeatFailureLimit: repeatLimit,
		}),
		agentLoop: agentLoop,
		canonical: canonicalizer.Middleware(canonicalizer.Canonicalizer{Inventory: inventory}),
		egressMW:  egress.Middleware(processor),
	}, controlplane.FileDigest(ctx, cfg.AssetsFile), nil
}

// perRuntime runs the middleware the call's runtime holds.
func (gw *Gateway) perRuntime(pick func(*callControls) broker.Middleware) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			return pick(gw.callRuntime(ctx).calls)(next)(ctx, call)
		}
	}
}

// scrubLine applies the live runtime's egress DLP to one log line.
func (gw *Gateway) scrubLine(line string) string {
	if rt := gw.Plane.Current(); rt != nil && rt.Value != nil && rt.Value.calls != nil {
		return rt.Value.calls.egress.ScrubLine(line)
	}
	return egress.Processor{}.ScrubLine(line)
}
