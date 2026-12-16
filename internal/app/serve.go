package app

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/ingress/admin"
	"github.com/kochabx/airlock/internal/ingress/console"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	ingressmcp "github.com/kochabx/airlock/internal/ingress/mcp"
	"github.com/kochabx/airlock/internal/oauth"
	"github.com/kochabx/airlock/internal/plugin"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/storage/accounts"
)

// OpenAudit builds the audit sink: a JSONL file (hash-chained when
// configured), stderr, ClickHouse and syslog. Every sink must accept an
// event for the write to count as successful.
//
// On error everything opened so far is closed and the closer is a no-op.
func OpenAudit(cfg controlplane.Config) (_ audit.Sink, _ func() error, err error) {
	var sinks audit.Sinks
	var closers []io.Closer
	closeAll := func() error {
		var errs []error
		for _, c := range closers {
			errs = append(errs, c.Close())
		}
		return errors.Join(errs...)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, closeAll())
		}
	}()
	noop := func() error { return nil }
	if cfg.Audit.File != "" {
		if cfg.Audit.HashChain {
			chain, file, err := audit.OpenChain(cfg.Audit.File)
			if err != nil {
				return nil, noop, err
			}
			closers = append(closers, file)
			sinks = append(sinks, chain)
		} else {
			file, err := os.OpenFile(cfg.Audit.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
			if err != nil {
				return nil, noop, err
			}
			closers = append(closers, file)
			sinks = append(sinks, &audit.JSONL{Writer: file})
		}
	}
	if cfg.Audit.Stderr {
		sinks = append(sinks, &audit.JSONL{Writer: os.Stderr})
	}
	if c := cfg.Audit.ClickHouse; c != nil {
		password := ""
		if !c.Password.IsZero() {
			var err error
			if password, err = c.Password.Reveal(); err != nil {
				return nil, noop, err
			}
		}
		sink, err := audit.NewClickHouse(c.URL, c.Table, c.User, password)
		if err != nil {
			return nil, noop, err
		}
		sinks = append(sinks, sink)
	}
	if cfg.Audit.Syslog != "" {
		s, err := audit.DialSyslog(cfg.Audit.Syslog)
		if err != nil {
			return nil, noop, err
		}
		closers = append(closers, s)
		sinks = append(sinks, s)
	}
	return audit.MetricsSink{Sink: sinks}, closeAll, nil
}

// serveMetrics exposes Prometheus metrics on a separate listener so the
// endpoint can stay on an internal interface, optionally behind a token.
func serveMetrics(
	ctx context.Context,
	cfg *controlplane.Metrics,
	handler http.Handler,
	logger *slog.Logger,
) (func(), error) {
	token := ""
	if !cfg.Token.IsZero() {
		var err error
		if token, err = cfg.Token.Reveal(); err != nil {
			return nil, err
		}
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token != "" &&
			subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	//nolint:contextcheck // metrics listener has no parent request context
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("metrics listener: %w", err)
	}
	server := &http.Server{
		Handler: mux, ReadHeaderTimeout: shortTimeout,
		ReadTimeout: shortTimeout, WriteTimeout: time.Minute, IdleTimeout: 2 * time.Minute,
	}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("metrics server stopped", "error", err)
		}
	}()
	return func() {
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), shortTimeout)
		defer cancel()
		if server.Shutdown(shutdown) != nil {
			_ = server.Close()
		}
	}, nil
}

// openForensics opens the forensic log once per gateway: the pipeline and
// the LLM proxy share the instance, so their appends never interleave in
// forensics.jsonl through two independent file handles.
func openForensics(cfg controlplane.Config, gw *Gateway) (*audit.Forensics, error) {
	gw.forensicsMu.Lock()
	defer gw.forensicsMu.Unlock()
	if gw.forensics != nil || cfg.Audit.ForensicsFile == "" {
		return gw.forensics, nil
	}
	key, err := os.ReadFile(cfg.Audit.ForensicsPublicKeyFile)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(cfg.Audit.ForensicsFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	foren, err := audit.NewForensics(file, string(key))
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	gw.closers = append(gw.closers, file)
	gw.forensics = foren
	return foren, nil
}

func newOIDC(o *controlplane.OIDC) *httpserver.OIDC {
	groups := map[string]httpserver.GroupGrant{}
	for name, g := range o.Groups {
		groups[name] = httpserver.GroupGrant{
			StaffRoles: g.StaffRoles, Roles: g.Roles,
			Tenant:       g.Tenant,
			Environments: g.Environments,
			Scopes:       g.Scopes,
		}
	}
	return &httpserver.OIDC{
		Issuer: o.Issuer, Audience: o.Audience, JWKSURL: o.JWKSURL,
		SubjectClaim: o.SubjectClaim, AgentClaim: o.AgentClaim,
		GroupsClaim: o.GroupsClaim, Groups: groups,
	}
}

// accountOIDC reserves service-account subjects for credentials issued by Airlock.
type accountOIDC struct {
	inner broker.AuthN
	users iam.AccountStore
}

func (a accountOIDC) Authenticate(ctx context.Context, token string, md map[string]string) (broker.Principal, error) {
	p, err := a.inner.Authenticate(ctx, token, md)
	if err != nil {
		return broker.Principal{}, err
	}
	if a.users != nil {
		// Lookup sees deleted accounts too: a name once held by a service
		// account, or deleted, is never reused by an OIDC token.
		u, err := a.users.Lookup(ctx, p.Subject)
		switch {
		case errors.Is(err, iam.ErrAccountDeleted):
			return broker.Principal{}, httpserver.ErrUnauthenticated
		case err == nil && (u.Kind == broker.AccountKindService || u.Disabled):
			return broker.Principal{}, httpserver.ErrUnauthenticated
		case err != nil && !errors.Is(err, iam.ErrAccountNotFound):
			return broker.Principal{}, httpserver.ErrUnauthenticated
		}
	}
	p.AccountKind = broker.AccountKindUser
	return p, nil
}

// Authenticators resolves identities on the MCP and management planes.
func Authenticators(cfg controlplane.Config, users iam.AccountStore) (agent, management broker.AuthN) {
	tokens := accounts.TokenAuth{Store: users}
	agents := httpserver.Chain{tokens}
	people := httpserver.Chain{tokens}
	if o := cfg.OIDC; o != nil {
		oidc := accountOIDC{inner: newOIDC(o), users: users}
		agents, people = append(agents, oidc), append(people, oidc)
	}
	return agents, people
}

// ServeOptions are command-line switches for `airlock serve`.
type ServeOptions struct {
	// UI mounts the embedded management console at /ui (HTTP mode only).
	UI bool
}

// RunHTTP serves Streamable HTTP, plan review and the admin API.
func RunHTTP(
	ctx context.Context,
	cfg controlplane.Config,
	sink audit.Sink,
	logger *slog.Logger,
	opts ServeOptions,
) (err error) {
	gw, err := New(ctx, cfg, sink, logger)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, gw.Close()) }()
	if gw.Accounts == nil {
		return errors.New("HTTP mode keeps users in the approval database: set storage.path or storage.postgres")
	}
	// Console and access events go to the database audit log as well.
	sink = gw.Audit
	agent, management := Authenticators(cfg, gw.Accounts)
	server := gw.Server(logger)
	adminCfg := admin.Config{
		Reviewer:    management,
		AdminAuth:   management,
		Requester:   management,
		Plans:       gw.Desk(),
		Pending:     gw.pendingHub,
		Admin:       adminAPI{gw},
		Upstreams:   upstreamAPI{gw},
		Roles:       roleAPI{gw},
		Governance:  governanceAPI{gw},
		AuditSearch: AuditSearcher(gw.AuditLog, cfg.Audit.File),
		Registry:    gw.RegistryFor,
		Directory:   gw.Accounts,
		APITokens:   gw.Accounts,
		Security:    gw.Accounts,
		UserOptions: gw.userOptions,
		UI:          opts.UI,
	}
	if gw.TOTP != nil {
		adminCfg.TOTP = gw.TOTP
	}
	adminCfg.IAMGuard, err = buildIAMGuard(cfg, gw.Accounts)
	if err != nil {
		return err
	}
	if gw.ToolReviews != nil {
		adminCfg.Exports = exportDesk{gw}
	}
	if gw.Grants != nil {
		adminCfg.Grants = gw.GrantDesk()
		if adminCfg.Reviewer != nil {
			server.Access = &ingressmcp.Access{Desk: adminCfg.Grants, Audit: sink}
			server.Sync(gw.promptArguments)
		}
	}
	var uiAuth *console.UIAuth
	if opts.UI {
		logger.Info("management console enabled", "path", "/ui")
		if uiAuth, err = consoleAuth(ctx, cfg, gw, sink, logger); err != nil {
			return err
		}
	} else if need, err := gw.Accounts.NeedsSetup(ctx); err == nil && need {
		logger.Warn("no administrator yet: restart with serve --ui and create one at /ui/")
	}
	var mcpSessions broker.MCPSessionStore
	if cfg.Agent.Responses.LargeResults.Artifacts() {
		mcpSessions = gw.store.Sessions
	}
	var sharedLimits broker.Counter
	if gw.store.Shared() {
		sharedLimits = gw.store.Counter
	}
	dataCfg := httpserver.DataPlaneConfig{
		MCPSessions: mcpSessions,
		Agent:       agent,
		Server:      server.MCP,
		Ready:       gw.Ready,
	}
	if a := cfg.AuthorizationServer; a != nil {
		if !opts.UI {
			return errors.New("authorizationServer needs serve --ui: users sign in and consent in the console")
		}
		oauthSrv, err := newOAuthServer(ctx, cfg, gw, sink, logger)
		if err != nil {
			return err
		}
		dataCfg.OAuth, dataCfg.OAuthConsoleURL = oauthSrv, cfg.ConsoleOrigin()
		adminCfg.OAuth = oauthSrv
		dataCfg.Agent = httpserver.Chain{oauthSrv, agent}
		dataCfg.Resource = &httpserver.ProtectedResource{
			Resource:             oauthSrv.Resource(),
			AuthorizationServers: []string{oauthSrv.Metadata()["issuer"].(string)},
			Scopes:               []string{oauth.Scope},
			BearerMethods:        []string{"header"},
			ResourceName:         "airlock",
		}
		logger.Info("built-in OAuth authorization server enabled", "issuer", cfg.OAuthIssuer(), "resource", oauthSrv.Resource())
	}
	if o := cfg.OIDC; o != nil && cfg.OIDCResource() != "" {
		dataCfg.Resource = &httpserver.ProtectedResource{
			Resource:             cfg.OIDCResource(),
			AuthorizationServers: []string{o.Issuer},
			BearerMethods:        []string{"header"},
			ResourceName:         "airlock",
		}
	}
	if cfg.AdminListen != "" {
		logger.Info("management plane on a separate listener", "listen", cfg.Listen, "adminListen", cfg.AdminListen)
	}
	protoCfg := cfg
	if rt := gw.rt(); rt != nil && rt.config != nil {
		protoCfg = *rt.config
	}
	protos, err := gw.startProtocols(protocolEnv{ctx: ctx, sink: sink, logger: logger}, protoCfg)
	if err != nil {
		return err
	}
	if protos.a2a != nil {
		dataCfg.A2A = gw.protocolHandler(a2aHandler)
		logger.Info("modular A2A protocol gateway enabled")
	}
	if protos.llm != nil {
		dataCfg.LLM = gw.protocolHandler(llmHandler)
		logger.Info("modular LLM routing proxy enabled")
	}
	var onShutdown func()
	if gw.pendingHub != nil {
		onShutdown = gw.pendingHub.Shutdown
	}
	var cookieAuth httpserver.CookieAuth
	if uiAuth != nil {
		cookieAuth = uiAuth
	}
	h := httpserver.Server{
		Data: dataCfg,
		Admin: httpserver.AdminPlaneConfig{
			Listen:     cfg.AdminListen,
			OnShutdown: onShutdown,
			Mount: func(engine *gin.Engine, rt *httpserver.Runtime) {
				admin.Mount(engine, rt, adminCfg)
			},
		},
		Console: httpserver.ConsoleConfig{
			UI:         opts.UI,
			CookieAuth: cookieAuth,
			Mount: func(engine *gin.Engine, rt *httpserver.Runtime) {
				console.Mount(engine, rt, uiAuth)
			},
		},
		Shared: httpserver.SharedInfraConfig{
			Audit:          sink,
			Logger:         logger,
			SharedLimits:   sharedLimits,
			TrustedProxies: cfg.TrustedProxies,
		},
	}
	return h.Listen(ctx, cfg.Listen)
}

// consoleAuth builds the --ui sign-in: local passwords always, OIDC SSO
// with oidc.ui, TOTP for everyone, and the one-time setup token while no
// administrator exists.
func consoleAuth(
	ctx context.Context,
	cfg controlplane.Config,
	gw *Gateway,
	sink broker.AuditSink,
	logger *slog.Logger,
) (*console.UIAuth, error) {
	auth := &console.UIAuth{
		Accounts: gw.Accounts, Bootstrap: gw.Accounts, Security: gw.Accounts,
		TOTP: gw.TOTP, Audit: sink, Logger: logger, NewTOTP: newTOTP,
		TrustedProxies: httpserver.NewProxyTrust(cfg.TrustedProxies)}
	if o := cfg.OIDC; o != nil && o.UI != nil {
		redirectURL := cfg.OIDCRedirectURL()
		auth.SSO = &console.SSO{
			OIDC: newOIDC(o), ClientID: o.UI.ClientID, RedirectURL: redirectURL, Scopes: o.UI.Scopes,
		}
		if !o.UI.ClientSecret.IsZero() {
			secret, err := o.UI.ClientSecret.Reveal()
			if err != nil {
				return nil, err
			}
			auth.SSO.ClientSecret = secret
		}
		logger.Info("console SSO enabled", "issuer", o.Issuer, "redirect", redirectURL)
	}
	if sealer, err := encryptionKey(cfg); err != nil {
		return nil, err
	} else if sealer != nil {
		derived, err := sealer.Derive("airlock:console-session:v1")
		if err != nil {
			return nil, err
		}
		auth.SessionKey = derived.MasterBytes()
	} else if gw.store != nil && gw.store.Shared() {
		// Replicas behind one load balancer must read each other's cookies.
		return nil, errors.New("storage.postgres with --ui needs secretKey shared by every replica")
	} else {
		auth.SessionKey = make([]byte, 32)
		_, _ = rand.Read(auth.SessionKey)
		logger.Warn("console sessions use a random per-process key; set secretKey when running several replicas")
	}
	if gw.store != nil && gw.store.Shared() {
		auth.SharedLimits = gw.store.Counter
	}
	need, err := gw.Accounts.NeedsSetup(ctx)
	if err != nil {
		return nil, err
	}
	if need {
		token := console.NewSetupToken()
		issued, err := gw.Accounts.IssueSetupToken(ctx, token, setupTokenTTL)
		switch {
		case err != nil:
			return nil, fmt.Errorf("setup token: %w", err)
		case issued:
			logger.Warn("airlock has no administrator yet: open /ui/ and enter this one-time setup token",
				"setupToken", token)
		default:
			logger.Warn("airlock has no administrator yet: use the setup token another replica logged")
		}
	}
	return auth, nil
}

// setupTokenTTL bounds how long a first-run setup token works.
const setupTokenTTL = 24 * time.Hour

// newTOTP makes a key for an enrolling user and the QR code of its
// otpauth:// URI.
func newTOTP(account string, key []byte) (console.TOTPOffer, error) {
	key, uri, qr, err := approval.TOTPEnrollment(account, key)
	if err != nil {
		return console.TOTPOffer{}, err
	}
	return console.TOTPOffer{Key: key, URI: uri, QR: qr}, nil
}

// adminAPI exposes the control plane to the admin routes.
type adminAPI struct{ gw *Gateway }

// Snapshot is the read-only configuration view: names, targets and
// exposure rules, never credentials (only the names of secret references).
func (a adminAPI) Snapshot(context.Context) map[string]any {
	s := a.gw.Plane.Current()
	tools := []string{}
	exported := []map[string]any{}
	for _, b := range s.Value.catalog.All(broker.KindTool) {
		tools = append(tools, b.Name)
		item := map[string]any{
			"name":     b.Name,
			"upstream": b.Connector,
			"tool":     b.Downstream,
			"access":   b.Access,
			"scope":    b.Scope,
			"roles":    b.Roles,
			"approval": b.Approval,
		}
		if len(b.ParamLocks) > 0 {
			item["paramLocks"], item["paramLockMode"] = b.ParamLocks, b.ParamLockMode
		}
		exported = append(exported, item)
	}
	upstreams := []map[string]any{}
	for _, name := range slices.Sorted(maps.Keys(s.Value.upstreams)) {
		u := s.Value.upstreams[name]
		src := u.Source
		if src == "" {
			src = "yaml"
		}
		item := map[string]any{"name": name, "transport": u.Transport, "source": src}
		if u.Transport == broker.TransportStdio && u.Container != nil {
			item["image"] = u.Container.Image
		} else {
			item["endpoint"] = u.Endpoint
		}
		upstreams = append(upstreams, item)
	}
	plugins := []map[string]any{}
	if installed, err := plugin.ListInstalled(PluginSettings(a.gw.cfg.Plugins)); err == nil {
		for _, p := range installed {
			plugins = append(plugins, map[string]any{"name": p.Name, "kind": p.Kind, "enabled": p.Enabled})
		}
	}
	return map[string]any{
		"version":        s.Version,
		"loaded":         s.Loaded,
		"tools":          tools,
		"policy_version": a.gw.Policy.Version(),
		"upstreams":      upstreams,
		"exports":        exported,
		"plugins":        plugins,
	}
}

// AuditSearcher backs GET /admin/audit, returning the newest matches
// (oldest first) from the database audit log, or else from the local JSONL
// audit file. With neither it reports the log as unsearchable.
func AuditSearcher(store broker.AuditStore, file string) func(context.Context, admin.AuditQuery) ([]broker.AuditEvent, error) {
	return func(ctx context.Context, q admin.AuditQuery) ([]broker.AuditEvent, error) {
		query := broker.AuditQuery{
			TraceID: q.TraceID, Tool: q.Tool, Subject: q.Subject, Outcome: q.Outcome, PlanID: q.PlanID,
			Since: q.SinceTime, Until: q.UntilTime, Limit: max(q.Limit, 1),
		}
		var events []broker.AuditEvent
		switch {
		case store != nil:
			var err error
			if events, err = store.Search(ctx, query); err != nil {
				return nil, err
			}
		case file != "":
			//nolint:gosec // G304: operator-configured audit file path
			f, err := os.Open(file)
			if err != nil {
				return nil, err
			}
			defer func() { _ = f.Close() }()
			info, err := f.Stat()
			if err != nil {
				return nil, err
			}
			if events, err = audit.SearchNewest(ctx, f, info.Size(), query); err != nil {
				return nil, err
			}
		default:
			return nil, admin.ErrAuditUnsearchable
		}
		return events, nil
	}
}

func (a adminAPI) Status(ctx context.Context) any { return a.gw.Status(ctx) }

func (a adminAPI) CachedStatus(ctx context.Context, maxAge time.Duration) any {
	return a.gw.CachedStatus(ctx, maxAge)
}

func (a adminAPI) ResumeUpstream(ctx context.Context, server string) error {
	return a.gw.ResumeUpstream(ctx, server)
}

func (a adminAPI) Sync(ctx context.Context, wait bool) (string, brokercp.SyncStatus, error) {
	gw := a.gw
	epochCtx, cancel := context.WithTimeout(ctx, pendingAnnounceTimeout)
	_, err := gw.store.SyncStatus.BumpEpoch(epochCtx)
	cancel()
	if err != nil {
		return "", brokercp.SyncStatus{}, fmt.Errorf("%w: %w", brokercp.ErrSyncUnavailable, err)
	}
	attempt := gw.requestSync("manual", brokercp.PendingSync)
	if wait {
		version, err := gw.waitSync(ctx, attempt)
		return version, brokercp.SyncStatus{}, err
	}
	return "", gw.syncStatus(ctx), nil
}

// Serve loads the configuration at path and runs the gateway until ctx ends:
// Streamable HTTP when listen is set, otherwise stdio.
func Serve(ctx context.Context, path string, logger *slog.Logger, opts ServeOptions) error {
	if path == "" {
		return fmt.Errorf("set AIRLOCK_CONFIG or --config")
	}
	cfg, err := controlplane.Load(path)
	if err != nil {
		return err
	}
	if opts.UI && cfg.Listen == "" {
		return fmt.Errorf("--ui needs HTTP mode: set listen in the configuration")
	}
	if cfg.LogFile != "" {
		file, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer file.Close()
		// Every record goes to stderr for the host and to the log file.
		logger = slog.New(slog.NewMultiHandler(logger.Handler(), slog.NewJSONHandler(file, nil)))
	}
	shutdown, metricsHandler, err := audit.StartTelemetry(
		ctx,
		audit.TelemetryOptions{OTLP: cfg.Telemetry, Prometheus: cfg.Metrics != nil},
	)
	if err != nil {
		return err
	}
	// Telemetry flushes on every exit path, including a failed start below.
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		if err := shutdown(ctx); err != nil {
			logger.Warn("telemetry shutdown failed", "error", err)
		}
	}()
	if cfg.Metrics != nil {
		stop, err := serveMetrics(ctx, cfg.Metrics, metricsHandler, logger)
		if err != nil {
			return err
		}
		defer stop()
	}
	sink, closeAudit, err := OpenAudit(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = closeAudit() }()
	if cfg.Listen != "" {
		return RunHTTP(ctx, cfg, sink, logger, opts)
	}
	return Run(ctx, cfg, sink, logger, ingressmcp.StdioTransport(ctx))
}

// exportDesk adapts the gateway's tool review to admin.ExportReview.
type exportDesk struct{ *Gateway }

type upstreamAPI struct{ gw *Gateway }

func (a upstreamAPI) Capabilities(ctx context.Context) brokercp.UpstreamCapabilities {
	return a.gw.UpstreamCapabilities(ctx)
}

func (a upstreamAPI) List(ctx context.Context) ([]brokercp.UpstreamRecord, error) {
	return a.gw.ListDynamicUpstreams(ctx)
}

func (a upstreamAPI) Get(ctx context.Context, name string) (brokercp.UpstreamRecord, error) {
	return a.gw.GetDynamicUpstream(ctx, name)
}

func (a upstreamAPI) Create(ctx context.Context, req admin.UpstreamCreateRequest, actor string) (brokercp.UpstreamRecord, error) {
	u, err := manage.UnmarshalDynamicUpstream(req.Upstream, json.RejectUnknownMembers(true))
	if err != nil {
		return brokercp.UpstreamRecord{}, fmt.Errorf("%w: invalid upstream JSON: %v", brokercp.ErrUpstreamInvalid, err)
	}
	var rules []controlplane.Rule
	if len(req.Rules) > 0 {
		if err := json.Unmarshal(req.Rules, &rules, json.RejectUnknownMembers(true)); err != nil {
			return brokercp.UpstreamRecord{}, fmt.Errorf("%w: invalid rules JSON: %v", brokercp.ErrUpstreamInvalid, err)
		}
	}
	return a.gw.CreateDynamicUpstream(ctx, req.Name, req.Enabled, u, rules, req.Secrets, actor)
}

func (a upstreamAPI) Update(ctx context.Context, name string, req admin.UpstreamUpdateRequest, actor string) (brokercp.UpstreamRecord, error) {
	u, err := manage.UnmarshalDynamicUpstream(req.Upstream, json.RejectUnknownMembers(true))
	if err != nil {
		return brokercp.UpstreamRecord{}, fmt.Errorf("%w: invalid upstream JSON: %v", brokercp.ErrUpstreamInvalid, err)
	}
	var rules []controlplane.Rule
	if len(req.Rules) > 0 {
		if err := json.Unmarshal(req.Rules, &rules, json.RejectUnknownMembers(true)); err != nil {
			return brokercp.UpstreamRecord{}, fmt.Errorf("%w: invalid rules JSON: %v", brokercp.ErrUpstreamInvalid, err)
		}
	}
	return a.gw.UpdateDynamicUpstream(ctx, name, req.Version, req.Enabled, u, rules, req.SecretAction, req.Secrets, req.SecretDeletes, actor)
}

func (a upstreamAPI) Delete(ctx context.Context, name, actor string) error {
	return a.gw.DeleteDynamicUpstream(ctx, name, actor)
}

func (a upstreamAPI) Probe(ctx context.Context, name string) (brokercp.UpstreamProbeResult, error) {
	return a.gw.ProbeUpstream(ctx, name)
}

func (a upstreamAPI) Upgrade(ctx context.Context, name string, req admin.UpstreamUpgradeRequest, actor string) (brokercp.UpstreamRecord, error) {
	return a.gw.UpgradeUpstream(ctx, name, req.Image, actor)
}

func (a upstreamAPI) History(ctx context.Context, name string) ([]brokercp.UpstreamHistoryEntry, error) {
	return a.gw.ListUpstreamHistory(ctx, name)
}

func (a upstreamAPI) Rollback(ctx context.Context, name string, req admin.UpstreamRollbackRequest, actor string) (brokercp.UpstreamRecord, error) {
	return a.gw.RollbackUpstream(ctx, name, req.Version, actor)
}

type governanceAPI struct{ gw *Gateway }

func (a governanceAPI) GetEgress(ctx context.Context) (jsontext.Value, error) {
	v, err := a.gw.GetEgressConfig(ctx)
	if err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

func (a governanceAPI) UpdateEgress(ctx context.Context, raw jsontext.Value, actor string) (jsontext.Value, error) {
	var eg controlplane.Egress
	if err := json.Unmarshal(raw, &eg, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %v", brokercp.ErrGovernanceInvalid, err)
	}
	out, err := a.gw.UpdateEgressConfig(ctx, eg, actor)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

func (a governanceAPI) PreviewEgress(ctx context.Context, text string) brokercp.EgressPreviewResult {
	return a.gw.PreviewEgress(ctx, text)
}

func (a governanceAPI) GetEnvironment(ctx context.Context) (string, error) {
	return a.gw.GetEnvironment(ctx)
}

func (a governanceAPI) UpdateEnvironment(ctx context.Context, env, actor string) (string, error) {
	return a.gw.UpdateEnvironment(ctx, env, actor)
}

func (a governanceAPI) ListAssets(ctx context.Context) ([]brokercp.AssetRecord, error) {
	return a.gw.ListAssets(ctx)
}

func (a governanceAPI) PutAsset(ctx context.Context, rec brokercp.AssetRecord, actor string) error {
	return a.gw.PutAsset(ctx, rec, actor)
}

func (a governanceAPI) DeleteAsset(ctx context.Context, name, actor string) error {
	return a.gw.DeleteAsset(ctx, name, actor)
}

func (a governanceAPI) GetLimits(ctx context.Context) (jsontext.Value, error) {
	v, err := a.gw.GetLimits(ctx)
	if err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

func (a governanceAPI) UpdateLimits(ctx context.Context, raw jsontext.Value, actor string) (jsontext.Value, error) {
	var lim controlplane.Limits
	if err := json.Unmarshal(raw, &lim, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %v", brokercp.ErrGovernanceInvalid, err)
	}
	out, err := a.gw.UpdateLimits(ctx, lim, actor)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

func (a governanceAPI) ListLLMRoutes(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	return a.gw.ListLLMRoutes(ctx)
}

func (a governanceAPI) PutLLMRoute(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	return a.gw.PutLLMRoute(ctx, name, spec, actor)
}

func (a governanceAPI) DeleteLLMRoute(ctx context.Context, name, actor string) error {
	return a.gw.DeleteLLMRoute(ctx, name, actor)
}

func (a governanceAPI) ListA2AAgents(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	return a.gw.ListA2AAgents(ctx)
}

func (a governanceAPI) PutA2AAgent(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	return a.gw.PutA2AAgent(ctx, name, spec, actor)
}

func (a governanceAPI) DeleteA2AAgent(ctx context.Context, name, actor string) error {
	return a.gw.DeleteA2AAgent(ctx, name, actor)
}

func (a governanceAPI) ListComposites(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	return a.gw.ListComposites(ctx)
}

func (a governanceAPI) PutComposite(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	return a.gw.PutComposite(ctx, name, spec, actor)
}

func (a governanceAPI) DeleteComposite(ctx context.Context, name, actor string) error {
	return a.gw.DeleteComposite(ctx, name, actor)
}

func (a governanceAPI) GetNotify(ctx context.Context) (jsontext.Value, error) {
	v, err := a.gw.GetNotifyDTOs(ctx)
	if err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

func (a governanceAPI) UpdateNotify(ctx context.Context, raw jsontext.Value, actor string) (jsontext.Value, error) {
	var dtos []notifyDTO
	if err := json.Unmarshal(raw, &dtos, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %v", brokercp.ErrGovernanceInvalid, err)
	}
	out, err := a.gw.UpdateNotifyDTOs(ctx, dtos, actor)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

func (a governanceAPI) TestNotify(ctx context.Context, msg string) brokercp.NotifyTestResult {
	return a.gw.TestNotify(ctx, msg)
}

func (a governanceAPI) ListPolicies(ctx context.Context) ([]brokercp.CustomPolicyRecord, error) {
	return a.gw.ListCustomPolicies(ctx)
}

func (a governanceAPI) PutPolicy(ctx context.Context, rec brokercp.CustomPolicyRecord, actor string) (brokercp.CustomPolicyRecord, error) {
	return a.gw.PutCustomPolicy(ctx, rec, actor)
}

func (a governanceAPI) DeletePolicy(ctx context.Context, name, actor string) error {
	return a.gw.DeleteCustomPolicy(ctx, name, actor)
}
