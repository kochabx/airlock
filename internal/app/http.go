package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/ingress/admin"
	"github.com/kochabx/airlock/internal/ingress/console"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	ingressmcp "github.com/kochabx/airlock/internal/ingress/mcp"
	"github.com/kochabx/airlock/internal/controlplane/oauth"
)

// ServeOptions are command-line switches for `airlock serve`.
type ServeOptions struct {
	// UI mounts the embedded management console at /ui (HTTP mode only).
	UI bool
	// SeedFile is an optional one-time YAML/JSON seed imported on first empty-database startup.
	SeedFile string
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
	//nolint:contextcheck // Graceful cleanup must outlive the serving context.
	defer func() { err = errors.Join(err, gw.Close()) }()
	if gw.Accounts == nil {
		return errors.New("HTTP mode keeps users in the approval database: set storage.path or storage.postgres")
	}
	if opts.SeedFile != "" && gw.Capabilities != nil {
		raw, err := os.ReadFile(opts.SeedFile)
		if err != nil {
			return fmt.Errorf("read seed file: %w", err)
		}
		seeded, _, err := manage.SeedOnce(ctx, gw.Capabilities, gw.store.Upstreams, raw, "bootstrap", gw.effectiveConfig())
		if err != nil {
			return err
		}
		if seeded {
			gw.requestSync("seed", brokercp.PendingCapabilities, brokercp.PendingUpstreams)
			_ = gw.WaitSync(ctx)
		}
	}
	// Console and access events go to the database audit log as well.
	sink = gw.Audit
	agent, management := authenticators(ctx, cfg, gw.Accounts)
	//nolint:contextcheck // Server construction installs callbacks that receive their own request contexts.
	server := gw.Server(logger)
	adminCfg := admin.Config{
		Reviewer:      management,
		AdminAuth:     management,
		Requester:     management,
		Plans:         gw.Desk(),
		Pending:       gw.events.hub,
		Admin:         adminAPI{gw},
		Upstreams:     upstreamAPI{gw: gw, svc: gw.manage.upstreamsSvc},
		Roles:       roleAPI{gw},
		Governance:  governanceAPI{svc: gw.manage.govSvc, gw: gw},
		Capabilities:     gw.manage.capSvc,
		CapabilityOps:  catalogOpsAPI{gw},
		AuditSearch: AuditSearcher(gw.AuditLog, cfg.Audit.File),
		AuditSummary:  AuditSummarizer(gw.AuditLog, cfg.Audit.File),
		Tools:      gw.ToolsFor,
		Directory:     gw.Accounts,
		APITokens:     gw.Accounts,
		Security:      gw.Accounts,
		UserOptions:   gw.userOptions,
		UI:            opts.UI,
	}
	if cfg.AdminListen != "" {
		adminCfg.EffectiveConfig = func() (any, error) {
			snapshot := gw.Plane.Current()
			rt := snapshot.Value
			return controlplane.ProjectEffective(snapshot.Version, *rt.staticCfg, *rt.declaredCfg)
		}
	}
	if gw.TOTP != nil {
		adminCfg.TOTP = gw.TOTP
	}
	var changeStore brokercp.ChangeStore
	if gw.store != nil {
		changeStore = gw.store.Changes
	}
	adminCfg.ChangeGuard, err = buildChangeGuard(cfg, changeStore)
	if err != nil {
		return err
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
		if cfg.OIDC != nil {
			return errors.New("oidc and authorizationServer both publish /mcp's authorization server: keep one")
		}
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
	if err := gw.Plane.WithCurrent(func(snapshot *controlplane.Snapshot[*runtime]) error {
		_, err := gw.startProtocols(protocolEnv{ctx: ctx, sink: sink, logger: logger}, *snapshot.Value.effectiveCfg)
		return err
	}); err != nil {
		return err
	}
	dataCfg.A2A, dataCfg.PinA2A = gw.protocolHandler(a2aHandler), gw.pinProtocol(a2aHandler)
	dataCfg.LLM, dataCfg.PinLLM = gw.protocolHandler(llmHandler), gw.pinProtocol(llmHandler)
	var onShutdown func()
	if gw.events.hub != nil {
		onShutdown = gw.events.hub.Shutdown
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
			//nolint:contextcheck // Mounted handlers use the context of each HTTP request.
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
			OIDC: newOIDC(ctx, o), ClientID: o.UI.ClientID, RedirectURL: redirectURL, Scopes: o.UI.Scopes,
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
	sealer, err := encryptionKey(cfg)
	switch {
	case err != nil:
		return nil, err
	case sealer != nil:
		derived, err := sealer.Derive("airlock:console-session:v1")
		if err != nil {
			return nil, err
		}
		auth.SessionKey = derived.MasterBytes()
	case gw.store != nil && gw.store.Shared():
		// Replicas behind one load balancer must read each other's cookies.
		return nil, errors.New("storage.postgres with --ui needs secretKey shared by every replica")
	default:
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

// SetupTokenTTL bounds how long a first-run setup token works.
const SetupTokenTTL = setupTokenTTL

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

// ErrConfigPathRequired is returned when no configuration file was selected.
var ErrConfigPathRequired = errors.New("set AIRLOCK_CONFIG or --config")

// Serve loads the configuration at path and runs the gateway until ctx ends:
// Streamable HTTP when listen is set, otherwise stdio.
func Serve(ctx context.Context, path string, logger *slog.Logger, opts ServeOptions) error {
	if path == "" {
		return ErrConfigPathRequired
	}
	ctx = controlplane.WithFileReads(ctx)
	cfg, err := controlplane.LoadContext(ctx, path)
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
	//nolint:contextcheck // Flushing must survive cancellation of the serving context.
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
