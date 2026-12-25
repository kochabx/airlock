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

	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/dataplane/egress"
	ingressmcp "github.com/kochabx/airlock/internal/ingress/mcp"
	"github.com/kochabx/airlock/internal/controlplane/plugin"
	"github.com/kochabx/airlock/internal/dataplane/policy"
	"github.com/kochabx/airlock/internal/runner"
	"github.com/kochabx/airlock/internal/dataplane/secrets"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// StartupTimeout bounds initial upstream startup and preflight probes.
	StartupTimeout    = startupTimeout
	CheckLeaseTimeout = checkLeaseTimeout
	CheckStoreTimeout = checkStoreTimeout
	startupTimeout    = 15 * time.Second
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
	drift       broker.DriftStore
	events      pendingState
	statusCache statusHealthCache
	statusObs   statusObserver
	manage      manageServices

	// store is the opened storage backend.
	store *Stores
	// Audit receives events raised outside the call pipeline (console
	// actions, alerts); it includes AuditLog.
	Audit audit.Sink
	// AuditLog keeps audit events in the approval database for console
	// search (nil with the memory store).
	AuditLog broker.AuditStore
	// Catalog holds unified discovered/approved tools, variants, resources, and prompts.
	Capabilities brokercp.CapabilityStore
	caps capState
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
	hooksMu     sync.Mutex
	hooks       []*plugin.Hook
	hookSink    *hookAuditSink
	lifecycle   lifecycleState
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

type manageServices struct {
	reconciler   atomic.Pointer[manage.Reconciler]
	overlays     *manage.OverlayPipeline
	rolesSvc     *manage.RolesService
	upstreamsSvc *manage.UpstreamsService
	govSvc       *manage.GovernanceService
	capSvc       *manage.CapabilitiesService
}

type pendingState struct {
	// hub feeds the console's live badges (GET /events).
	hub *brokercp.PendingHub
	// dirty has bit i set when brokercp.PendingKinds[i] changed and
	// is not yet relayed; wake (capacity 1) wakes relayPending.
	dirty atomic.Uint32
	wake  chan struct{}
}

type lifecycleState struct {
	closers []io.Closer
	stopsMu sync.Mutex
	stopped bool
	stops   []func()
}

func (gw *Gateway) currentStaticCfg() controlplane.Config {
	return *gw.rt().staticCfg
}

func (gw *Gateway) effectiveConfig() controlplane.Config {
	return *gw.rt().effectiveCfg
}

func DefaultRunnerClient(cfg controlplane.Config) (brokercp.RunnerClient, error) {
	return defaultRunnerClient(cfg)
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
	if cfg, rev, err = gw.manage.overlays.Apply(ctx, cfg, true); err != nil {
		return nil, err
	}
	declared := cfg
	gw.caps.autoApprove = !cfg.Storage.Durable()
	var revision string
	if gw.Capabilities != nil {
		if revision, err = gw.Capabilities.Revision(ctx); err != nil {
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
	initial.plugins = plugins
	initial.revisions = rev
	if revision != "" {
		initial.revisions[brokercp.DomainCapabilities] = revision
	}
	initial.staticCfg, initial.declaredCfg = &staticInit, &declared
	if initial.policyModules, err = gw.readCustomPolicyModules(ctx); err != nil {
		//nolint:contextcheck // Runner restoration must finish after failed startup cancels its context.
		gw.discard(initial)
		return nil, err
	}
	gw.Plane = controlplane.New(
		&controlplane.Snapshot[*runtime]{Value: initial, Version: initial.index.Version(), Loaded: time.Now()},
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
	hooks, postCall, err := startHooksFor(ctx, plugins)
	if err != nil {
		return nil, err
	}
	gw.hookSink = &hookAuditSink{base: sink}
	gw.hookSink.set(hooks)
	gw.hooks = hooks
	if len(hooks) > 0 {
		sink = gw.hookSink
		gw.alerts.Store(alertSink{sink})
	}
	if gw.lark != nil {
		gw.lark.Audit = sink
	}
	// Set once the audit_sink hooks are attached: everything that audits
	// through gw.Audit (the console, A2A, the LLM proxy) reaches them too.
	gw.Audit = sink
	gw.manage.rolesSvc.Audit = sink
	gw.postCall = postCall
	initial.hooks, initial.postCall = hooks, postCall
	if initial.calls, initial.assetDigest, err = gw.newControls(ctx, applied, postCall); err != nil {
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
		notifiers, err := gw.manage.govSvc.PrepareNotifiersFor(ctx, next.Value.effectiveCfg.Approval.Notify)
		if err != nil {
			return nil, err
		}
		return func() { gw.dynNotifier.set(notifiers) }, nil
	})
	gw.Plane.OnSwap = append(gw.Plane.OnSwap, func(ctx context.Context, next *controlplane.Snapshot[*runtime]) {
		gw.loader.Commit(next.Value.bundle)
		gw.activate(next.Value)
		gw.published(next.Value)
		if next.Value.hooksStarted {
			gw.hookSink.set(next.Value.hooks)
			gw.Secrets.SetEnv(next.Value.effectiveCfg.Secrets.Env)
			gw.Policy.SetVetoes(next.Value.vetoes)
			gw.hooksMu.Lock()
			gw.plugins = next.Value.plugins
			gw.hooks = next.Value.hooks
			gw.postCall = next.Value.postCall
			gw.hooksMu.Unlock()
			if prev := next.Value.previous; prev != nil && len(prev.hooks) > 0 {
				oldHooks := prev.hooks
				gw.drain(func() {
					for _, h := range oldHooks {
						h.Close()
					}
				}, drainMinimum)
			}
		}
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

type hookAuditSink struct {
	base  audit.Sink
	hooks atomic.Pointer[[]*plugin.Hook]
}

func (s *hookAuditSink) set(hooks []*plugin.Hook) {
	cp := slices.Clone(hooks)
	s.hooks.Store(&cp)
}

func (s *hookAuditSink) Write(ctx context.Context, event audit.Event) error {
	if err := s.base.Write(ctx, event); err != nil {
		return err
	}
	if ptr := s.hooks.Load(); ptr != nil {
		for _, h := range *ptr {
			if err := h.Write(ctx, event); err != nil {
				return err
			}
		}
	}
	return nil
}

// startHooksFor starts plugin hook processes for the given plugin list.
// On error any processes already started are closed before returning.
func startHooksFor(ctx context.Context, plugins []plugin.Loaded) ([]*plugin.Hook, []egress.PostCallHook, error) {
	var hooks []*plugin.Hook
	var postCall []egress.PostCallHook
	for _, p := range plugins {
		if p.Spec.Hooks == nil {
			continue
		}
		hook, err := plugin.StartHook(ctx, p)
		if err != nil {
			for _, h := range hooks {
				h.Close()
			}
			return nil, nil, err
		}
		hooks = append(hooks, hook)
		postCall = append(postCall, hook)
	}
	return hooks, postCall, nil
}

// buildPipeline assembles the call pipeline; the order of the middlewares
// is the order every call passes through.
func (gw *Gateway) Ready(ctx context.Context) error {
	if gw.Plane == nil || gw.rt() == nil {
		return errors.New("no configuration is serving yet")
	}
	return gw.store.Ping(ctx)
}

// Close stops background work, downstreams, hooks and stores.
func (gw *Gateway) addStop(stop func()) {
	gw.lifecycle.stopsMu.Lock()
	if !gw.lifecycle.stopped {
		gw.lifecycle.stops = append(gw.lifecycle.stops, stop)
		gw.lifecycle.stopsMu.Unlock()
		return
	}
	gw.lifecycle.stopsMu.Unlock()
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
	gw.hooksMu.Lock()
	hooks := gw.hooks
	gw.hooks = nil
	gw.hooksMu.Unlock()
	for _, hook := range hooks {
		hook.Close()
	}
	// Stops (telemetry callbacks, monitors, the notification queue) still
	// read the stores, so they run before the database and Redis close.
	gw.lifecycle.stopsMu.Lock()
	stops := gw.lifecycle.stops
	gw.lifecycle.stopped, gw.lifecycle.stops = true, nil
	gw.lifecycle.stopsMu.Unlock()
	for _, stop := range stops {
		stop()
	}
	for _, c := range gw.lifecycle.closers {
		errs = append(errs, c.Close())
	}
	if gw.runner != nil {
		errs = append(errs, gw.runner.Close())
		gw.runner = nil
	}
	gw.lifecycle.closers = nil
	return errors.Join(errs...)
}

// Server exposes the gateway to MCP clients.
func (gw *Gateway) Server(logger *slog.Logger) *ingressmcp.Server {
	hasWrites := gw.rt().index.HasWrites()
	s := ingressmcp.NewServer(
		gw.Pipeline,
		func() broker.CapabilityIndex { return gw.rt().index },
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

// OAuthCredentials builds the oauth:<name> token sources; reveal resolves
// client secrets (strictly when serving, leniently for `airlock check`).
func OAuthCredentials(
	configured map[string]controlplane.OAuthCredential,
	reveal func(controlplane.SecretString) (string, error),
) (map[string]*secrets.OAuth, error) {
	return oauthCredentials(configured, reveal)
}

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
