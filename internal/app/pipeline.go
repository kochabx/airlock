package app

import (
	"context"
	"fmt"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/dataplane/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/dataplane/binding"
	"github.com/kochabx/airlock/internal/dataplane/policy"
)

func (gw *Gateway) buildPipeline(cfg controlplane.Config, sink audit.Sink) error {
	logger := gw.logger
	forensics, err := openForensics(cfg, gw)
	if err != nil {
		return err
	}
	calls, err := audit.NewCalls()
	if err != nil {
		return err
	}
	middlewares := []broker.Middleware{gw.pinRuntime, audit.TelemetryMiddleware(calls)}
	if fr := cfg.Audit.FlightRecorder; fr != nil {
		recorder, err := audit.StartFlightRecorder(fr.Directory, time.Duration(fr.LatencyMS)*time.Millisecond, logger)
		if err != nil {
			return fmt.Errorf("flight recorder: %w", err)
		}
		gw.addStop(recorder.Stop)
		middlewares = append(middlewares, recorder.Middleware())
	}
	gw.authorize = gw.buildReadAuthorizationPipeline(cfg)
	gw.metaGuard = gw.buildMetaToolPipeline()
	gw.Pipeline = gw.buildCallPipeline(cfg, sink, middlewares, forensics)
	return nil
}

func (gw *Gateway) buildReadAuthorizationPipeline(cfg controlplane.Config) *broker.Pipeline {
	view := func(ctx context.Context) binding.View { return gw.callRuntime(ctx).index }
	// AuthorizeRead re-checks a read against the live catalog, policy and
	// access windows without running it: no audit record, loop count,
	// history entry, egress or post-call hook.
	return broker.NewPipeline(
		func(context.Context, *broker.Call) (*broker.Result, error) { return &broker.Result{}, nil },
		gw.pinRuntime,
		binding.Middleware(view),
		broker.ReadOnlyExecutionGuard,
		gw.perRuntime(func(c *callControls) broker.Middleware { return c.canonical }),
		(&policy.History{Store: gw.store.History}).Attach(),
		policy.Middleware(gw.Policy, gw.revalidate),
		gw.bindServiceTarget,
		approval.JIT(gw.Grants, cfg.Approval.AlwaysReviewSubjects),
	)
}

func (gw *Gateway) buildMetaToolPipeline() *broker.Pipeline {
	// Meta tools (search, access requests, artifact reads) never reach a
	// downstream but still spend the caller's quotas and session budget.
	return broker.NewPipeline(
		func(context.Context, *broker.Call) (*broker.Result, error) { return &broker.Result{}, nil },
		gw.pinRuntime,
		gw.perRuntime(func(c *callControls) broker.Middleware { return c.quota }),
		gw.perRuntime(func(c *callControls) broker.Middleware { return c.loop }),
	)
}

func (gw *Gateway) buildCallPipeline(
	cfg controlplane.Config,
	sink audit.Sink,
	middlewares []broker.Middleware,
	forensics *audit.Forensics,
) *broker.Pipeline {
	view := func(ctx context.Context) binding.View { return gw.callRuntime(ctx).index }
	return broker.NewPipeline(gw.terminal, append(
		middlewares,
		audit.Middleware(sink, cfg.Audit.Failure, gw.logger, gw.scrubLine),
		// Coarse quotas run before any parsing, policy or database work, so a
		// flood of requests cannot amplify into AST, OPA or plan-store load.
		gw.perRuntime(func(c *callControls) broker.Middleware { return c.quota }),
		approval.Load(gw.Plans, gw.autoExecutes),
		gw.perRuntime(func(c *callControls) broker.Middleware { return c.agentLoop }),
		// Loop protection runs before binding.Middleware so repeated
		// invalid_arguments, unknown_tool, and param_locked failures are tracked.
		gw.perRuntime(func(c *callControls) broker.Middleware { return c.loop }),
		binding.Middleware(view),
		broker.ReadOnlyExecutionGuard,
		// Per-tool quotas need the resolved binding.
		connector.QuotaMiddleware(gw.store.Limiter, connector.Quotas{PerTool: gw.toolRate}),
		gw.perRuntime(func(c *callControls) broker.Middleware { return c.canonical }),
		// Policy sees the session's recent calls (input.facts.history), so
		// it can stop toxic flows such as a write after a secret was read.
		(&policy.History{Store: gw.store.History}).Middleware(),
		policy.Middleware(gw.Policy, gw.revalidate),
		gw.bindServiceTarget,
		// An active access window waives single approvals and forces forensics.
		approval.JIT(gw.Grants, cfg.Approval.AlwaysReviewSubjects),
		audit.ForensicsMiddleware(forensics),
		approval.Gate(gw.Plans, audit.Intent(sink), gw.dryRun, cfg.ReviewURL(), gw.logger, gw.autoExecutes),
		gw.perRuntime(func(c *callControls) broker.Middleware { return c.egressMW }),
		// Identical in-flight reads share one downstream request; with
		// cacheSeconds the raw result is reused. Egress still runs per call.
		gw.cacheReads,
		connector.ResilienceMiddleware(gw.callControl),
	)...)
}
