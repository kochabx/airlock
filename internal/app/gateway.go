package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/egress"
	"github.com/kochabx/airlock/internal/exports"
	ingressmcp "github.com/kochabx/airlock/internal/ingress/mcp"
	"github.com/kochabx/airlock/internal/plugin"
	"github.com/kochabx/airlock/internal/policy"
	"github.com/kochabx/airlock/internal/runner"
	"github.com/kochabx/airlock/internal/secrets"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	startupTimeout = 15 * time.Second
	// planExpirySweep is how often plans past their expiry are announced.
	planExpirySweep = 30 * time.Second
	// auditPruneSweep is how often audit events past retention are deleted.
	auditPruneSweep = time.Hour
	// shortTimeout bounds small housekeeping I/O: an alert write, a
	// metrics server shutdown, a retry pause.
	shortTimeout = 5 * time.Second
	// shutdownGrace lets telemetry and stores flush when the gateway stops.
	shutdownGrace = 10 * time.Second
	// drainSlack is added to a retired upstream's call timeout before it is
	// stopped; drainMinimum is the shortest drain.
	drainSlack   = 5 * time.Second
	drainMinimum = 30 * time.Second
	// checkLeaseTimeout bounds issuing one credential in `airlock check`.
	checkLeaseTimeout = 20 * time.Second
	// checkStoreTimeout bounds the state store probes in `airlock check`.
	checkStoreTimeout = 10 * time.Second
)

type Gateway struct {
	Plane  *controlplane.Plane[*runtime]
	Policy *policy.Engine
	Plans  plans.Store
	// Accounts are the users (HTTP mode; nil with the memory store).
	Accounts iam.AccountStore
	// TOTP checks users' second factor (nil without the account store).
	TOTP *approval.TOTP
	// Grants are the JIT access windows (kept in the plan store).
	Grants plans.GrantStore
	// lark is the Feishu/Lark approval channel, when configured.
	lark      *approval.Lark
	larkApp   approval.LarkApp
	Pipeline  *broker.Pipeline
	Principal broker.Principal
	Secrets   *secrets.Broker
	Salts     broker.SaltStore
	drift     broker.DriftStore
	// pendingHub feeds the console's live badges (GET /events).
	pendingHub *brokercp.PendingHub
	// pendingDirty has bit i set when brokercp.PendingKinds[i] changed and
	// is not yet relayed; pendingWake (capacity 1) wakes relayPending.
	pendingDirty  atomic.Uint32
	pendingWake   chan struct{}
	statusCache   statusHealthCache
	statusObs     statusObserver
	reconciler    atomic.Pointer[manage.Reconciler]
	overlays      *manage.OverlayPipeline
	rolesSvc      *manage.RolesService
	upstreamsSvc  *manage.UpstreamsService
	govSvc        *manage.GovernanceService
	exportsSvc    *manage.ReviewService
	exportsCfgSvc *manage.ExportsConfigService

	// store is the opened storage backend.
	store *Stores
	// Audit receives events raised outside the call pipeline (console
	// actions, alerts); it includes AuditLog.
	Audit audit.Sink
	// AuditLog keeps audit events in the approval database for console
	// search (nil with the memory store).
	AuditLog broker.AuditStore
	// ToolReviews holds console-reviewed tool descriptors (LockConsole mode).
	ToolReviews brokercp.ReviewStore
	exports     exportsState
	// postCall are the plugin hooks egress runs after each call.
	postCall []egress.PostCallHook
	// serversMu guards servers, which reloads walk while new sessions
	// register.
	serversMu sync.Mutex
	plugins   []plugin.Loaded
	loader    *policy.Loader
	// forensics is the one forensic log writer (see openForensics).
	forensicsMu sync.Mutex
	forensics   *audit.Forensics
	// protocols is the live A2A/LLM set; protocolEnv builds new ones on
	// reload (nil until the HTTP server is assembled).
	protocols   atomic.Pointer[protocols]
	protocolEnv atomic.Pointer[protocolEnv]
	hooks       []*plugin.Hook
	closers     []io.Closer
	stopsMu     sync.Mutex
	stopped     bool
	stops       []func()
	servers     []*ingressmcp.Server
	logger      *slog.Logger
	cancel      context.CancelFunc
	background  sync.WaitGroup
	// bgctx is the background context; bgMu orders new background work
	// against Close.
	bgctx   context.Context
	bgMu    sync.Mutex
	pending []func(context.Context) // background work submitted before start
	// authorize is the side-effect-free read authorization pipeline.
	authorize *broker.Pipeline
	// metaGuard limits the gateway's own meta tools.
	metaGuard *broker.Pipeline
	drainMu   sync.Mutex
	draining  map[uint64]func()
	drainSeq  uint64
	alerts    atomic.Value // audit.Sink for alerts raised outside a call

	runner       brokercp.RunnerClient
	dynNotifier  dynamicNotifier
	notifyClient *http.Client
}

func (gw *Gateway) currentStaticCfg() controlplane.Config {
	return *gw.rt().staticCfg
}

func (gw *Gateway) effectiveConfig() controlplane.Config {
	return *gw.rt().effectiveCfg
}

var defaultRunnerClient = func(cfg controlplane.Config) (brokercp.RunnerClient, error) {
	if cfg.Runtime == nil || cfg.Runtime.Endpoint == "" {
		return nil, nil
	}
	var tok string
	if !cfg.Runtime.Token.IsZero() {
		var err error
		tok, err = cfg.Runtime.Token.Reveal()
		if err != nil {
			return nil, fmt.Errorf("runtime.token: %w", err)
		}
	}
	opts := runner.ClientOptions{
		Endpoint: cfg.Runtime.Endpoint,
		Token:    tok,
	}
	tlsCfg := cfg.Runtime.TLS
	if tlsCfg == nil && strings.HasPrefix(cfg.Runtime.Endpoint, "https://") {
		tlsCfg = cfg.TLS
	}
	if tlsCfg != nil {
		opts.CAFile = tlsCfg.CAFile
		opts.CertFile = tlsCfg.CertFile
		opts.KeyFile = tlsCfg.KeyFile
	}
	return runner.NewClient(opts)
}

// rt returns the live runtime.
func (gw *Gateway) rt() *runtime { return gw.Plane.Current().Value }

// New starts every downstream and plugin hook the configuration needs and
// reconciles them before any call is served. On error nothing is left running.
func New(ctx context.Context, cfg controlplane.Config, sink audit.Sink, logger *slog.Logger) (*Gateway, error) {
	return newGateway(ctx, cfg, sink, logger, nil)
}

func newGateway(ctx context.Context, cfg controlplane.Config, sink audit.Sink, logger *slog.Logger,
	bundleClient *http.Client) (_ *Gateway, err error) {
	ctx = controlplane.WithFileReads(ctx)
	gw := &Gateway{
		logger:    logger,
		Principal: broker.Principal{Roles: slices.Clone(cfg.Stdio.Roles), Subject: cfg.Stdio.Principal, Agent: cfg.Stdio.Agent},
	}
	staticInit := cfg
	gw.alerts.Store(alertSink{sink})
	// gw is a local, not the named result, so `return nil, err` cannot hide
	// it from this cleanup: a failed startup stops everything it started.
	//nolint:contextcheck // Failed startup cleanup outlives the startup context.
	defer func() {
		if err != nil {
			err = errors.Join(err, gw.Close())
		}
	}()
	if err := gw.openStorage(ctx, cfg); err != nil {
		return nil, err
	}
	gw.initServices()
	var rev brokercp.RevisionVector
	if cfg, rev, err = gw.overlays.Apply(ctx, cfg, true); err != nil {
		return nil, err
	}
	declared := cfg
	// Rules expand from the approved descriptors before plugins apply and
	// the first runtime is built.
	revision, err := gw.setupExportLocks(ctx, &cfg)
	if err != nil {
		return nil, err
	}
	if gw.ToolReviews != nil && revision == "" {
		if revision, err = gw.ToolReviews.Revision(ctx); err != nil {
			return nil, err
		}
	}
	if err := gw.setupSecrets(cfg); err != nil {
		return nil, err
	}
	if gw.runner == nil {
		rc, rerr := defaultRunnerClient(cfg)
		if rerr != nil {
			return nil, rerr
		}
		gw.runner = rc
	}
	applied, plugins, err := ApplyPlugins(cfg)
	if err != nil {
		return nil, err
	}
	gw.plugins = plugins
	gw.Secrets.Env = applied.Secrets.Env
	initial, err := gw.build(ctx, applied, plugins, nil, rev[brokercp.DomainUpstreams])
	if err != nil {
		return nil, err
	}
	initial.revisions = rev
	if revision != "" {
		initial.revisions["reviews"] = revision
	}
	initial.staticCfg, initial.declaredCfg = &staticInit, &declared
	if initial.policyModules, err = gw.readCustomPolicyModules(ctx); err != nil {
		//nolint:contextcheck // Runner restoration must finish after failed startup cancels its context.
		gw.discard(initial)
		return nil, err
	}
	gw.Plane = controlplane.New(
		&controlplane.Snapshot[*runtime]{Value: initial, Version: initial.catalog.Version(), Loaded: time.Now()},
	)
	gw.Plane.Logger = logger
	gw.Plane.Build = gw.rebuild
	//nolint:contextcheck // The discard callback rolls back using a bounded cleanup context.
	gw.Plane.OnDiscard = func(s *controlplane.Snapshot[*runtime]) { gw.discard(s.Value) }
	gw.activate(initial)
	gw.published(initial)

	if err := gw.setupPolicy(ctx, plugins, bundleClient); err != nil {
		return nil, err
	}
	//nolint:contextcheck // Initial state reads use the bounded startup context.
	if err := gw.setupState(); err != nil {
		return nil, err
	}
	gw.AuditLog = gw.store.Audit
	sink = audit.Sinks{sink, gw.AuditLog}
	gw.alerts.Store(alertSink{sink})
	sink, postCall, err := gw.startHooks(ctx, sink)
	if err != nil {
		return nil, err
	}
	// Set once the audit_sink hooks are attached: everything that audits
	// through gw.Audit (the console, A2A, the LLM proxy) reaches them too.
	gw.Audit = sink
	gw.rolesSvc.Audit = sink
	gw.postCall = postCall
	if initial.calls, initial.assetDigest, err = gw.newControls(ctx, applied); err != nil {
		return nil, err
	}
	version, err := generationVersion(initial)
	if err != nil {
		return nil, err
	}
	gw.Plane.Current().Version = version
	//nolint:contextcheck // The reconciler starts with the gateway lifecycle context.
	gw.initReconciler()
	if err := gw.buildPipeline(cfg, sink); err != nil {
		return nil, err
	}
	gw.Plane.Prepare = append(gw.Plane.Prepare, func(ctx context.Context, next *controlplane.Snapshot[*runtime]) (func(), error) {
		if next.Value.revisions[brokercp.DomainGovernance] == gw.rt().revisions[brokercp.DomainGovernance] &&
			reflect.DeepEqual(next.Value.effectiveCfg.Approval.Notify, gw.rt().effectiveCfg.Approval.Notify) {
			return nil, nil
		}
		notifiers, err := gw.govSvc.PrepareNotifiersFor(ctx, next.Value.effectiveCfg.Approval.Notify)
		if err != nil {
			return nil, err
		}
		return func() { gw.dynNotifier.set(notifiers) }, nil
	})
	gw.Plane.OnSwap = append(gw.Plane.OnSwap, func(ctx context.Context, next *controlplane.Snapshot[*runtime]) {
		gw.loader.Commit(next.Value.bundle)
		gw.activate(next.Value)
		gw.published(next.Value)
		gw.serversMu.Lock()
		defer gw.serversMu.Unlock()
		for _, s := range gw.servers {
			gw.configureOptimization(s, next.Value.effectiveCfg)
			s.Sync(gw.promptArguments)
		}
	})
	//nolint:contextcheck // Telemetry instruments the gateway lifecycle.
	if err := gw.setupReloadTelemetry(); err != nil {
		return nil, err
	}
	if err := gw.registerGauges(); err != nil {
		return nil, err
	}
	gw.Plane.RememberFileReads(ctx)
	gw.startBackground(ctx)
	return gw, nil
}

// setupSecrets wires the secret broker: env, exec, OAuth and Vault sources.
func (gw *Gateway) setupSecrets(cfg controlplane.Config) (err error) {
	gw.Secrets = &secrets.Broker{
		Env:      cfg.Secrets.Env,
		Exec:     cfg.Secrets.Exec,
		Store:    gw.storeSecretProvider(),
		Reserved: cfg.SecretEnvNames(),
	}
	if gw.Secrets.OAuth, err = oauthCredentials(cfg.Secrets.OAuth, controlplane.SecretString.Reveal); err != nil {
		return err
	}
	if v := cfg.Secrets.Vault; v != nil {
		token, err := v.Token.Reveal()
		if err != nil {
			return err
		}
		var caFile string
		if v.TLS != nil {
			caFile = v.TLS.CAFile
		}
		if gw.Secrets.Vault, err = secrets.NewVault(v.Address, token, caFile); err != nil {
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
	view := func(ctx context.Context) exports.View { return gw.callRuntime(ctx).catalog }
	// AuthorizeRead re-checks a read against the live catalog, policy and
	// access windows without running it: no audit record, loop count,
	// history entry, egress or post-call hook.
	return broker.NewPipeline(
		func(context.Context, *broker.Call) (*broker.Result, error) { return &broker.Result{}, nil },
		gw.pinRuntime,
		exports.Middleware(view),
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
	view := func(ctx context.Context) exports.View { return gw.callRuntime(ctx).catalog }
	return broker.NewPipeline(gw.terminal, append(
		middlewares,
		audit.Middleware(sink, cfg.Audit.Failure, gw.logger, gw.scrubLine),
		// Coarse quotas run before any parsing, policy or database work, so a
		// flood of requests cannot amplify into AST, OPA or plan-store load.
		gw.perRuntime(func(c *callControls) broker.Middleware { return c.quota }),
		approval.Load(gw.Plans, gw.autoExecutes),
		gw.perRuntime(func(c *callControls) broker.Middleware { return c.agentLoop }),
		// Loop protection runs before exports.Middleware so repeated
		// invalid_arguments, unknown_tool, and param_locked failures are tracked.
		gw.perRuntime(func(c *callControls) broker.Middleware { return c.loop }),
		exports.Middleware(view),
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

// Ready reports whether a configuration is serving and the stores answer.
// Downstream health is deliberately not part of it: an unreachable MCP
// server fails only its own tools (circuit breaker, /admin/status), while
// the gateway keeps serving the others, approvals and the console. Tying
// readiness to every upstream would take all of that offline, and with a
// startup probe on /readyz restart the pod in a loop.
func (gw *Gateway) Ready(ctx context.Context) error {
	if gw.Plane == nil || gw.rt() == nil {
		return errors.New("no configuration is serving yet")
	}
	return gw.store.Ping(ctx)
}

// Close stops background work, downstreams, hooks and stores.
func (gw *Gateway) addStop(stop func()) {
	gw.stopsMu.Lock()
	if !gw.stopped {
		gw.stops = append(gw.stops, stop)
		gw.stopsMu.Unlock()
		return
	}
	gw.stopsMu.Unlock()
	stop()
}

func (gw *Gateway) Close() error {
	if gw.cancel != nil {
		gw.bgMu.Lock()
		gw.cancel()
		gw.bgMu.Unlock()
		gw.background.Wait()
		gw.removeSyncStatus()
	}
	var errs []error
	gw.drainMu.Lock()
	draining := gw.draining
	gw.draining = nil
	gw.drainMu.Unlock()
	for _, stop := range draining {
		stop()
	}
	if gw.Plane != nil {
		for name := range gw.rt().upstreams {
			errs = append(errs, gw.rt().stopUpstream(name))
		}
	}
	for _, hook := range gw.hooks {
		hook.Close()
	}
	// Stops (telemetry callbacks, monitors, the notification queue) still
	// read the stores, so they run before the database and Redis close.
	gw.stopsMu.Lock()
	stops := gw.stops
	gw.stopped, gw.stops = true, nil
	gw.stopsMu.Unlock()
	for _, stop := range stops {
		stop()
	}
	for _, c := range gw.closers {
		errs = append(errs, c.Close())
	}
	if gw.runner != nil {
		errs = append(errs, gw.runner.Close())
		gw.runner = nil
	}
	gw.hooks, gw.closers = nil, nil
	return errors.Join(errs...)
}

// Server exposes the gateway to MCP clients.
func (gw *Gateway) Server(logger *slog.Logger) *ingressmcp.Server {
	hasWrites := gw.rt().catalog.HasWrites()
	s := ingressmcp.NewServer(
		gw.Pipeline,
		func() broker.CapabilityCatalog { return gw.rt().catalog },
		gw.Principal,
		hasWrites,
		logger,
	)
	cfg := gw.effectiveConfig()
	if d := cfg.Agent.Discovery; d.Search() {
		s.Search = &ingressmcp.ToolSearch{AlwaysList: d.AlwaysList, MaxResults: d.MaxResults}
	}
	gw.configureOptimization(s, &cfg)
	s.ArtifactAuthorize = gw.AuthorizeRead
	s.MetaGuard = func(ctx context.Context, call *broker.Call) error {
		_, err := gw.metaGuard.Execute(ctx, call)
		return err
	}
	s.CompositeEgress = func(ctx context.Context, call *broker.Call, raw *broker.Result) (*broker.Result, error) {
		return gw.callRuntime(ctx).calls.egress.Process(ctx, call, raw)
	}
	s.AuditMeta = func(ctx context.Context, call *broker.Call, result *broker.Result) (*broker.Result, error) {
		handler := audit.Middleware(
			gw.alerts.Load().(alertSink).Sink,
			gw.callRuntime(ctx).effectiveCfg.Audit.Failure,
			gw.logger,
		)(
			func(context.Context, *broker.Call) (*broker.Result, error) { return result, nil },
		)
		return handler(ctx, call)
	}
	s.SecurityVersion = func() string { return gw.Policy.Version() }
	s.Sessions = gw.store.Sessions
	s.Sync(gw.promptArguments)
	s.OnSessionEnd = func(session string) { _ = gw.Salts.Forget(context.Background(), session) }
	gw.serversMu.Lock()
	gw.servers = append(gw.servers, s)
	gw.serversMu.Unlock()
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
	//nolint:contextcheck // Graceful cleanup must outlive the serving context.
	defer func() { err = errors.Join(err, gw.Close()) }()
	//nolint:contextcheck // Server construction installs callbacks that receive their own request contexts.
	return gw.Server(logger).Run(ctx, transport)
}

// CheckPlugins starts and reconciles the configured graph without serving MCP.
func CheckPlugins(ctx context.Context, cfg controlplane.Config, sink audit.Sink, logger *slog.Logger) error {
	gw, err := New(ctx, cfg, sink, logger)
	if err != nil {
		return err
	}
	//nolint:contextcheck // Cleanup uses a bounded context after the run context ends.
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
		var caFile string
		if o.TLS != nil {
			caFile = o.TLS.CAFile
		}
		client, err := secrets.NewOAuthClient(caFile)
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

func (gw *Gateway) configureOptimization(s *ingressmcp.Server, cfg *controlplane.Config) {
	if cfg == nil {
		return
	}
	settings := ingressmcp.OptimizationSettings{
		CompactDescriptions: cfg.Agent.Discovery.CompactDescriptions,
		Artifacts:           cfg.Agent.Responses.LargeResults.Artifacts(),
		ArtifactThreshold:   cfg.Agent.Responses.LargeResults.Threshold(),
		MaxResponseBytes:    cfg.Agent.Responses.MaxResponseBytes,
		Composites:          cfg.Agent.Calls.Composites,
	}
	s.ConfigureOptimization(settings)
}

// observeResponses records response-size and read-cache metrics when the
// gateway exports telemetry.
func observeResponses(cfg controlplane.Config) bool {
	return cfg.Telemetry || cfg.Metrics != nil
}
