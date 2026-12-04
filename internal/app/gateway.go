package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"airlock/internal/accounts"
	"airlock/internal/approval"
	"airlock/internal/audit"
	"airlock/internal/broker"
	"airlock/internal/canonicalizer"
	"airlock/internal/connector"
	"airlock/internal/controlplane"
	"airlock/internal/egress"
	"airlock/internal/exports"
	"airlock/internal/ingress"
	"airlock/internal/plugin"
	"airlock/internal/policy"
	"airlock/internal/secrets"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	startupTimeout = 15 * time.Second
	redisPrefix    = "airlock:"
	// planExpirySweep is how often plans past their expiry are announced.
	planExpirySweep = 30 * time.Second
	// auditPruneSweep is how often audit events past retention are deleted.
	auditPruneSweep = time.Hour
	// shortTimeout bounds small housekeeping I/O: an alert write, a
	// metrics server shutdown, a retry pause.
	shortTimeout = 5 * time.Second
	// shutdownGrace lets telemetry and stores flush when the gateway stops.
	shutdownGrace = 10 * time.Second
	// configPoll is how often configuration files are checked for changes.
	configPoll = 10 * time.Second
	// drainSlack is added to a retired upstream's call timeout before it is
	// stopped; drainMin is the shortest drain.
	drainSlack = 5 * time.Second
	drainMin   = 30 * time.Second
	// checkLeaseTimeout bounds issuing one credential in `airlock check`.
	checkLeaseTimeout = 20 * time.Second
	// checkStoreTimeout bounds the state store probes in `airlock check`.
	checkStoreTimeout = 10 * time.Second
)

type Gateway struct {
	Plane  *controlplane.Plane[*runtime]
	Policy *policy.Engine
	Plans  approval.Store
	// Accounts are the users (HTTP mode; nil with the memory store).
	Accounts *accounts.Store
	// TOTP checks users' second factor (nil without the account store).
	TOTP *approval.TOTP
	// Grants are the JIT access windows (kept in the plan store).
	Grants approval.GrantStore
	// lark is the Feishu/Lark approval channel, when configured.
	lark      *approval.Lark
	larkApp   approval.LarkApp
	Pipeline  *broker.Pipeline
	Principal broker.Principal
	Secrets   *secrets.Broker
	Salts     egress.SaltStore
	Redis     *redis.Client
	drift     connector.DriftStore

	cfg controlplane.Config
	// sql is the approval database (nil with the memory store).
	sql *approval.SQL
	// Audit receives events raised outside the call pipeline (console
	// actions, alerts); it includes AuditLog.
	Audit audit.Sink
	// AuditLog keeps audit events in the approval database for console
	// search (nil with the memory store).
	AuditLog *audit.Store
	// ToolReviews holds console-reviewed tool descriptors (LockConsole mode).
	ToolReviews *exports.ReviewStore
	exports     exportsState
	// assetEnvs are the environments named in the asset inventory.
	assetEnvs  []string
	plugins    []plugin.Loaded
	loader     *policy.Loader
	hooks      []*plugin.Hook
	closers    []io.Closer
	stops      []func()
	servers    []*ingress.Server
	logger     *slog.Logger
	cancel     context.CancelFunc
	background sync.WaitGroup
	// bgctx is the background context; bgMu orders new background work
	// against Close.
	bgctx    context.Context
	bgMu     sync.Mutex
	drainMu  sync.Mutex
	draining []func()
	egress   egress.Processor
	alerts   atomic.Value // audit.Sink for alerts raised outside a call
}

// rt returns the live runtime.
func (gw *Gateway) rt() *runtime { return gw.Plane.Current().Value }

// New starts every downstream and plugin hook the configuration needs and
// reconciles them before any call is served. On error nothing is left running.
func New(ctx context.Context, cfg controlplane.Config, sink audit.Sink, logger *slog.Logger) (_ *Gateway, err error) {
	gw := &Gateway{
		cfg: cfg, logger: logger,
		Principal: broker.Principal{Subject: cfg.Principal, Agent: cfg.Agent, Environment: cfg.Environment},
	}
	gw.alerts.Store(alertSink{sink})
	// gw is a local, not the named result, so `return nil, err` cannot hide
	// it from this cleanup: a failed startup stops everything it started.
	defer func() {
		if err != nil {
			err = errors.Join(err, gw.Close())
		}
	}()
	if w := cfg.SharedStoreWarning(); w != "" {
		logger.Warn(w)
	}
	// Rules expand from the approved descriptors before plugins apply and
	// the first runtime is built.
	if err := gw.setupExportLocks(ctx, &cfg); err != nil {
		return nil, err
	}
	gw.cfg = cfg
	applied, plugins, err := ApplyPlugins(cfg)
	if err != nil {
		return nil, err
	}
	gw.plugins = plugins
	// Redis comes first: connectors share drift marks through it from the
	// moment they start.
	if err := gw.setupRedis(ctx); err != nil {
		return nil, err
	}
	initial, err := gw.build(ctx, applied, plugins, nil)
	if err != nil {
		return nil, err
	}
	gw.Plane = controlplane.New(
		&controlplane.Snapshot[*runtime]{Value: initial, Version: initial.catalog.Version(), Loaded: time.Now()},
	)
	gw.Plane.Logger = logger
	gw.Plane.Build = gw.rebuild
	gw.Plane.OnDiscard = func(s *controlplane.Snapshot[*runtime]) { gw.discard(s.Value) }
	gw.published(initial)

	if err := gw.setupPolicy(ctx, plugins); err != nil {
		return nil, err
	}
	if err := gw.setupState(ctx); err != nil {
		return nil, err
	}
	gw.Audit = sink
	if gw.sql != nil {
		if gw.AuditLog, err = audit.OpenStore(ctx, gw.sql.DB(), gw.sql.Dialect()); err != nil {
			return nil, err
		}
		sink = audit.Sinks{sink, gw.AuditLog}
		gw.Audit = sink
		gw.alerts.Store(alertSink{sink})
	}
	if err := gw.setupSecrets(); err != nil {
		return nil, err
	}
	inventory, err := loadInventory(cfg.AssetsFile)
	if err != nil {
		return nil, err
	}
	gw.assetEnvs = inventory.Environments()

	sink, postCall, err := gw.startHooks(ctx, sink)
	if err != nil {
		return nil, err
	}
	if err := gw.buildPipeline(cfg, sink, postCall, inventory); err != nil {
		return nil, err
	}
	gw.Plane.OnSwap = append(gw.Plane.OnSwap, func(ctx context.Context, next *controlplane.Snapshot[*runtime]) error {
		if err := gw.loader.Load(ctx); err != nil {
			return err
		}
		// Nothing below can fail, so the old runtime is retired only once the
		// new one is certainly live.
		gw.activate(next.Value)
		gw.published(next.Value)
		for _, s := range gw.servers {
			s.Sync(gw.promptArguments)
		}
		return nil
	})
	if err := gw.registerGauges(); err != nil {
		return nil, err
	}
	gw.startBackground(ctx)
	return gw, nil
}

// setupSecrets wires the secret broker: env, exec, OAuth and Vault sources.
func (gw *Gateway) setupSecrets() (err error) {
	cfg := gw.cfg
	gw.Secrets = &secrets.Broker{Env: cfg.Secrets.Env, Exec: cfg.Secrets.Exec}
	if gw.Secrets.OAuth, err = oauthCredentials(cfg.Secrets.OAuth, controlplane.SecretString.Reveal); err != nil {
		return err
	}
	if v := cfg.Secrets.Vault; v != nil {
		token, err := v.Token.Reveal()
		if err != nil {
			return err
		}
		if gw.Secrets.Vault, err = secrets.NewVault(v.Address, token, v.CAFile); err != nil {
			return err
		}
	}
	return nil
}

// startHooks starts plugin hook processes; each one also receives audit
// events and post-call results, so the returned sink fans out to them.
func (gw *Gateway) startHooks(ctx context.Context, sink audit.Sink) (audit.Sink, []egress.PostCallHook, error) {
	sinks := audit.Sinks{sink}
	var postCall []egress.PostCallHook
	for _, p := range gw.plugins {
		if p.Spec.Hooks == nil {
			continue
		}
		hook, err := plugin.StartHook(ctx, p)
		if err != nil {
			return nil, nil, err
		}
		gw.hooks = append(gw.hooks, hook)
		sinks = append(sinks, hook)
		postCall = append(postCall, hook)
	}
	if len(gw.hooks) > 0 {
		sink = sinks
		gw.alerts.Store(alertSink{sink})
	}
	if gw.lark != nil {
		gw.lark.Audit = sink
	}
	return sink, postCall, nil
}

// buildPipeline assembles the call pipeline; the order of the middlewares
// is the order every call passes through.
func (gw *Gateway) buildPipeline(cfg controlplane.Config, sink audit.Sink, postCall []egress.PostCallHook, inventory canonicalizer.Inventory) error {
	logger := gw.logger
	forensics, err := openForensics(cfg, gw)
	if err != nil {
		return err
	}
	calls, err := audit.NewCalls()
	if err != nil {
		return err
	}
	var limiter connector.Limiter = &connector.LocalLimiter{}
	var counter connector.Counter = &connector.MemoryCounter{}
	if gw.Redis != nil {
		limiter = connector.RedisLimiter{Client: gw.Redis, Prefix: redisPrefix}
		counter = connector.RedisCounter{Client: gw.Redis, Prefix: redisPrefix}
	}
	view := func(ctx context.Context) exports.View { return gw.callRuntime(ctx).catalog }
	var custom []egress.CustomRule
	for _, r := range cfg.Egress.CustomRules {
		custom = append(custom, egress.CustomRule{Name: r.Name, Pattern: r.Pattern, Profile: r.Profile})
	}
	tuning, err := egress.NewTuning(custom, cfg.Egress.AllowKeys)
	if err != nil {
		return err
	}
	gw.egress = egress.Processor{Limits: gw.limits, Hooks: postCall, Salts: gw.Salts, Tuning: tuning}
	middlewares := []broker.Middleware{gw.pinRuntime, audit.TelemetryMiddleware(calls)}
	if fr := cfg.Audit.FlightRecorder; fr != nil {
		recorder, err := audit.StartFlightRecorder(fr.Directory, time.Duration(fr.LatencyMS)*time.Millisecond, logger)
		if err != nil {
			return fmt.Errorf("flight recorder: %w", err)
		}
		gw.stops = append(gw.stops, recorder.Stop)
		middlewares = append(middlewares, recorder.Middleware())
	}
	gw.Pipeline = broker.NewPipeline(gw.terminal, append(
		middlewares,
		audit.Middleware(sink, cfg.Audit.Failure, logger),
		// Coarse quotas run before any parsing, policy or database work, so a
		// flood of requests cannot amplify into AST, OPA or plan-store load.
		connector.QuotaMiddleware(
			limiter,
			connector.Quotas{
				PerPrincipal: cfg.Limits.PerPrincipal,
				PerTenant:    cfg.Limits.PerTenant,
				Global:       cfg.Limits.Global,
			},
		),
		approval.Load(gw.Plans),
		exports.Middleware(view),
		// Per-tool quotas need the resolved binding.
		connector.QuotaMiddleware(limiter, connector.Quotas{PerTool: gw.toolRate}),
		// Loop protection keys on the tool and its arguments.
		connector.LoopGuard(
			counter,
			connector.LoopLimits{
				MaxCallsPerSession: cfg.Limits.MaxCallsPerSession,
				RepeatFailureLimit: cfg.Limits.RepeatFailureLimit,
			},
		),
		canonicalizer.Middleware(canonicalizer.Canonicalizer{Inventory: inventory}),
		// Policy sees the session's recent calls (input.facts.history), so
		// it can stop toxic flows such as a write after a secret was read.
		(&policy.History{}).Middleware(),
		policy.Middleware(gw.Policy, gw.revalidate),
		gw.bindServiceTarget,
		// An active access window waives single approvals and forces forensics.
		approval.JIT(gw.Grants, cfg.Approval.AlwaysReviewSubjects),
		audit.ForensicsMiddleware(forensics),
		approval.Gate(gw.Plans, audit.Intent(sink), gw.dryRun, cfg.Approval.ReviewURL, gw.logger),
		egress.Middleware(gw.egress),
		// Identical in-flight reads share one downstream request; with
		// cacheSeconds the raw result is reused. Egress still runs per call.
		gw.cacheReads,
		connector.ResilienceMiddleware(gw.callControl),
	)...)
	return nil
}

// Ready reports whether every downstream answers a ping.
func (gw *Gateway) Ready(ctx context.Context) error {
	for _, d := range gw.rt().downstreams {
		if err := d.Health(ctx); err != nil {
			return err
		}
	}
	if gw.Redis != nil {
		return gw.Redis.Ping(ctx).Err()
	}
	return nil
}

// Close stops background work, downstreams, hooks and stores.
func (gw *Gateway) Close() error {
	if gw.cancel != nil {
		gw.bgMu.Lock()
		gw.cancel()
		gw.bgMu.Unlock()
		gw.background.Wait()
	}
	var errs []error
	gw.drainMu.Lock()
	for _, stop := range gw.draining {
		stop()
	}
	gw.draining = nil
	gw.drainMu.Unlock()
	if gw.Plane != nil {
		for name := range gw.rt().upstreams {
			errs = append(errs, gw.rt().stopUpstream(name))
		}
	}
	for _, hook := range gw.hooks {
		hook.Close()
	}
	for _, c := range gw.closers {
		errs = append(errs, c.Close())
	}
	for _, stop := range gw.stops {
		stop()
	}
	gw.hooks, gw.closers, gw.stops = nil, nil, nil
	return errors.Join(errs...)
}

// Server exposes the gateway to MCP clients.
func (gw *Gateway) Server(logger *slog.Logger) *ingress.Server {
	hasWrites := gw.rt().catalog.HasWrites()
	s := ingress.NewServer(
		gw.Pipeline,
		func() broker.CapabilityCatalog { return gw.rt().catalog },
		gw.Principal,
		hasWrites,
		logger,
	)
	if t := gw.cfg.ToolSearch; t != nil && t.Enabled {
		s.Search = &ingress.ToolSearch{AlwaysList: t.AlwaysList, MaxResults: t.MaxResults}
	}
	s.Sync(gw.promptArguments)
	s.OnSessionEnd = func(session string) { _ = gw.Salts.Forget(context.Background(), session) }
	gw.servers = append(gw.servers, s)
	return s
}

// Run serves one MCP client over transport, typically stdio.
func Run(
	ctx context.Context,
	cfg controlplane.Config,
	sink audit.Sink,
	logger *slog.Logger,
	transport mcp.Transport,
) (err error) {
	gw, err := New(ctx, cfg, sink, logger)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, gw.Close()) }()
	return gw.Server(logger).Run(ctx, transport)
}

// CheckPlugins starts and reconciles the configured graph without serving MCP.
func CheckPlugins(ctx context.Context, cfg controlplane.Config, sink audit.Sink, logger *slog.Logger) error {
	gw, err := New(ctx, cfg, sink, logger)
	if err != nil {
		return err
	}
	return gw.Close()
}

// oauthCredentials builds the oauth:<name> token sources; reveal resolves
// client secrets (strictly when serving, leniently for `airlock check`).
func oauthCredentials(
	configured map[string]controlplane.OAuthCredential,
	reveal func(controlplane.SecretString) (string, error),
) (map[string]*secrets.OAuth, error) {
	out := map[string]*secrets.OAuth{}
	for name, o := range configured {
		client, err := secrets.NewOAuthClient(o.CAFile)
		if err != nil {
			return nil, fmt.Errorf("secrets.oauth.%s: %w", name, err)
		}
		secret := ""
		if !o.ClientSecret.IsZero() {
			if secret, err = reveal(o.ClientSecret); err != nil {
				return nil, fmt.Errorf("secrets.oauth.%s.clientSecret: %w", name, err)
			}
		}
		out[name] = &secrets.OAuth{
			TokenURL:         o.TokenURL,
			ClientID:         o.ClientID,
			ClientSecret:     secret,
			SubjectTokenFile: o.SubjectTokenFile,
			SubjectTokenType: o.SubjectTokenType,
			Audience:         o.Audience,
			Resource:         o.Resource,
			Scope:            o.Scope,
			Client:           client,
		}
	}
	return out, nil
}
