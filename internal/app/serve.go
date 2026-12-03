package app

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"airlock/internal/audit"
	"airlock/internal/broker"
	"airlock/internal/controlplane"
	"airlock/internal/ingress"
	"airlock/internal/plugin"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// OpenAudit builds the audit sink: a JSONL file (hash-chained when
// configured), stderr, ClickHouse and syslog. Every sink must accept an
// event for the write to count as successful.
func OpenAudit(cfg controlplane.Config) (audit.Sink, func() error, error) {
	var sinks audit.Sinks
	var closers []io.Closer
	closeAll := func() error {
		var errs []error
		for _, c := range closers {
			errs = append(errs, c.Close())
		}
		return errors.Join(errs...)
	}
	if cfg.AuditFile != "" {
		if cfg.Audit.HashChain {
			chain, file, err := audit.OpenChain(cfg.AuditFile)
			if err != nil {
				return nil, closeAll, err
			}
			closers = append(closers, file)
			sinks = append(sinks, chain)
		} else {
			file, err := os.OpenFile(cfg.AuditFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
			if err != nil {
				return nil, closeAll, err
			}
			closers = append(closers, file)
			sinks = append(sinks, &audit.JSONL{Writer: file})
		}
	}
	if cfg.AuditStderr {
		sinks = append(sinks, &audit.JSONL{Writer: os.Stderr})
	}
	if c := cfg.Audit.ClickHouse; c != nil {
		password := ""
		if !c.Password.IsZero() {
			var err error
			if password, err = c.Password.Reveal(); err != nil {
				return nil, closeAll, err
			}
		}
		sinks = append(sinks, audit.ClickHouse{URL: c.URL, Table: c.Table, User: c.User, Password: password})
	}
	if cfg.Audit.Syslog != "" {
		s, err := audit.DialSyslog(cfg.Audit.Syslog)
		if err != nil {
			return nil, closeAll, err
		}
		closers = append(closers, s)
		sinks = append(sinks, s)
	}
	return audit.MetricsSink{Sink: sinks}, closeAll, nil
}

// serveMetrics exposes Prometheus metrics on a separate listener so the
// endpoint can stay on an internal interface, optionally behind a token.
func serveMetrics(ctx context.Context, cfg *controlplane.Metrics, handler http.Handler, logger *slog.Logger) (func(), error) {
	token := ""
	if !cfg.Token.IsZero() {
		var err error
		if token, err = cfg.Token.Reveal(); err != nil {
			return nil, err
		}
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("metrics listener: %w", err)
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("metrics server stopped", "error", err)
		}
	}()
	return func() {
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}, nil
}

func openForensics(cfg controlplane.Config, gw *Gateway) (*audit.Forensics, error) {
	if cfg.Audit.ForensicsFile == "" {
		return nil, nil
	}
	key, err := os.ReadFile(cfg.Audit.ForensicsPublicKeyFile)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(cfg.Audit.ForensicsFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	gw.closers = append(gw.closers, file)
	return audit.NewForensics(file, string(key))
}

func principal(i controlplane.Identity) broker.Principal {
	p := broker.Principal{Subject: i.Subject, Agent: i.Agent, Tenant: i.Tenant, Roles: i.Roles, AllowedEnvs: i.Environments}
	if p.Agent == "" {
		p.Agent = p.Subject
	}
	if len(i.Environments) == 1 {
		p.Environment = i.Environments[0]
	}
	return p
}

func newOIDC(o *controlplane.OIDC) *ingress.OIDC {
	return &ingress.OIDC{Issuer: o.Issuer, Audience: o.Audience, JWKSURL: o.JWKSURL, SubjectClaim: o.SubjectClaim, AgentClaim: o.AgentClaim, TenantClaim: o.TenantClaim, RolesClaim: o.RolesClaim, EnvironmentsClaim: o.EnvironmentsClaim}
}

// roleFilter admits principals from an authenticator that hold a role.
type roleFilter struct {
	inner broker.AuthN
	role  string
}

func (f roleFilter) Authenticate(ctx context.Context, token string, md map[string]string) (broker.Principal, error) {
	p, err := f.inner.Authenticate(ctx, token, md)
	if err != nil || !ingress.HasRole(p, f.role) {
		return broker.Principal{}, ingress.ErrUnauthenticated
	}
	return p, nil
}

// Authenticators builds agent, reviewer and admin authentication from
// configuration. Agent and reviewer credentials must be disjoint.
func Authenticators(cfg controlplane.Config, fallback broker.Principal) (agent, reviewer, admin broker.AuthN, err error) {
	agentTokens, reviewerTokens := ingress.Tokens{}, ingress.Tokens{}
	certs := ingress.Certificates{}
	if !cfg.AuthToken.IsZero() {
		token, err := cfg.AuthToken.Reveal()
		if err != nil {
			return nil, nil, nil, err
		}
		agentTokens[token] = fallback
	}
	for _, id := range cfg.Identities {
		if id.CommonName != "" {
			certs[id.CommonName] = principal(id)
		}
		if !id.Token.IsZero() {
			token, err := id.Token.Reveal()
			if err != nil {
				return nil, nil, nil, err
			}
			agentTokens[token] = principal(id)
		}
	}
	if !cfg.ApproverToken.IsZero() {
		token, err := cfg.ApproverToken.Reveal()
		if err != nil {
			return nil, nil, nil, err
		}
		reviewerTokens[token] = broker.Principal{Subject: ingress.Approver}
	}
	for _, id := range cfg.Reviewers {
		if id.Token.IsZero() {
			continue // an OIDC reviewer listed only for its TOTP secret or Lark identity
		}
		token, err := id.Token.Reveal()
		if err != nil {
			return nil, nil, nil, err
		}
		reviewerTokens[token] = principal(id)
	}
	for token := range reviewerTokens {
		if _, shared := agentTokens[token]; shared {
			return nil, nil, nil, errors.New("approver and agent credentials must differ")
		}
	}
	var oidc *ingress.OIDC
	if o := cfg.OIDC; o != nil {
		oidc = newOIDC(o)
	}
	agentChain := ingress.Chain{agentTokens, certs}
	reviewChain := ingress.Chain{reviewerTokens}
	adminChain := ingress.Chain{}
	if oidc != nil {
		agentChain = append(agentChain, oidc)
		reviewChain = append(reviewChain, roleFilter{oidc, "approver"})
		adminChain = append(adminChain, roleFilter{oidc, "admin"})
	}
	if !cfg.AdminToken.IsZero() {
		token, err := cfg.AdminToken.Reveal()
		if err != nil {
			return nil, nil, nil, err
		}
		if _, shared := agentTokens[token]; shared {
			return nil, nil, nil, errors.New("admin and agent credentials must differ")
		}
		adminChain = append(adminChain, ingress.Tokens{token: {Subject: "admin"}})
	}
	if len(reviewerTokens) > 0 || oidc != nil {
		reviewer = reviewChain
	}
	if len(adminChain) > 0 {
		admin = adminChain
	}
	if len(agentTokens) == 0 && len(certs) == 0 && oidc == nil {
		return nil, nil, nil, fmt.Errorf("HTTP mode needs auth_token_env, identities or oidc")
	}
	return agentChain, reviewer, admin, nil
}

// ServeOptions are command-line switches for `airlock serve`.
type ServeOptions struct {
	// UI mounts the embedded management console at /ui (HTTP mode only).
	UI bool
}

// RunHTTP serves Streamable HTTP, plan review and the admin API.
func RunHTTP(ctx context.Context, cfg controlplane.Config, sink audit.Sink, logger *slog.Logger, opts ServeOptions) (err error) {
	fallback := broker.Principal{Subject: cfg.Principal, Agent: cfg.Agent, Environment: cfg.Environment}
	agent, reviewer, admin, err := Authenticators(cfg, fallback)
	if err != nil {
		return err
	}
	gw, err := New(ctx, cfg, sink, logger)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, gw.Close()) }()
	server := gw.Server(logger)
	h := ingress.HTTP{
		Agent: agent, Reviewer: reviewer, AdminAuth: admin, Admin: adminAPI{gw}, Server: server.MCP,
		Plans: gw.Desk(), Audit: sink, Ready: gw.Ready, Logger: logger,
		UI: opts.UI, AuditSearch: AuditSearcher(cfg.AuditFile),
	}
	if opts.UI {
		logger.Info("management console enabled", "path", "/ui")
		if h.UIAuth, err = consoleSSO(cfg, logger); err != nil {
			return err
		}
	}
	if gw.Grants != nil {
		h.Grants = gw.GrantDesk()
	}
	if cfg.TLS != nil {
		h.TLS = &ingress.TLSFiles{CertFile: cfg.TLS.CertFile, KeyFile: cfg.TLS.KeyFile, ClientCAFile: cfg.TLS.ClientCAFile}
	}
	if h.AdminListen = cfg.AdminListen; h.AdminListen != "" {
		logger.Info("management plane on a separate listener", "listen", cfg.Listen, "adminListen", cfg.AdminListen)
	}
	return h.Listen(ctx, cfg.Listen)
}

// consoleSSO builds the --ui OIDC login when oidc.uiClientId is set.
func consoleSSO(cfg controlplane.Config, logger *slog.Logger) (*ingress.UIAuth, error) {
	o := cfg.OIDC
	if o == nil || o.UIClientID == "" {
		return nil, nil
	}
	auth := &ingress.UIAuth{
		OIDC:     newOIDC(o),
		ClientID: o.UIClientID, RedirectURL: o.UIRedirectURL, Scopes: o.UIScopes,
	}
	if !o.UIClientSecret.IsZero() {
		secret, err := o.UIClientSecret.Reveal()
		if err != nil {
			return nil, err
		}
		auth.ClientSecret = secret
	}
	if !o.UISessionKey.IsZero() {
		raw, err := o.UISessionKey.Reveal()
		if err != nil {
			return nil, err
		}
		if auth.SessionKey, err = sessionKey(raw); err != nil {
			return nil, fmt.Errorf("oidc.uiSessionKey: %w", err)
		}
	} else {
		auth.SessionKey = make([]byte, 32)
		_, _ = rand.Read(auth.SessionKey)
		logger.Warn("console SSO uses a random per-process session key; set oidc.uiSessionKey when running several replicas")
	}
	logger.Info("console SSO enabled", "issuer", o.Issuer, "redirect", o.UIRedirectURL)
	return auth, nil
}

// sessionKey decodes a 32-byte key given as base64 (standard or URL) or hex.
func sessionKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	for _, decode := range []func(string) ([]byte, error){hex.DecodeString, base64.StdEncoding.DecodeString, base64.RawStdEncoding.DecodeString, base64.URLEncoding.DecodeString, base64.RawURLEncoding.DecodeString} {
		if key, err := decode(raw); err == nil && len(key) == 32 {
			return key, nil
		}
	}
	return nil, errors.New("expected 32 bytes as base64 or hex")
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
		item := map[string]any{"name": b.Name, "upstream": b.Connector, "tool": b.Downstream, "risk": b.Risk, "scope": b.Scope, "roles": b.Roles, "approval": b.Approval}
		if len(b.ParamLocks) > 0 {
			item["paramLocks"], item["paramLockMode"] = b.ParamLocks, b.ParamLockMode
		}
		exported = append(exported, item)
	}
	upstreams := []map[string]any{}
	for _, name := range slices.Sorted(maps.Keys(s.Value.upstreams)) {
		u := s.Value.upstreams[name]
		item := map[string]any{"name": name, "transport": u.Transport}
		if u.Transport == "stdio" {
			item["command"] = u.Command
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
	return map[string]any{"version": s.Version, "loaded": s.Loaded, "tools": tools, "policy_version": a.gw.Policy.Version(),
		"upstreams": upstreams, "exports": exported, "plugins": plugins}
}

// AuditSearcher backs GET /admin/audit with the local JSONL audit file,
// returning the newest matches (oldest first). Without a file it reports
// the log as unsearchable.
func AuditSearcher(file string) func(context.Context, ingress.AuditQuery) ([]any, error) {
	return func(ctx context.Context, q ingress.AuditQuery) ([]any, error) {
		if file == "" {
			return nil, ingress.ErrAuditUnsearchable
		}
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		limit := max(q.Limit, 1)
		var newest []any
		_, err = audit.Search(f, audit.Query{TraceID: q.TraceID, Tool: q.Tool, Subject: q.Subject, Outcome: q.Outcome, PlanID: q.PlanID}, func(e audit.Event, _ jsontext.Value) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			newest = append(newest, e)
			if len(newest) > limit {
				newest = newest[1:]
			}
			return nil
		})
		return newest, err
	}
}

func (a adminAPI) Status(ctx context.Context) any { return a.gw.Status(ctx) }

func (a adminAPI) ResumeUpstream(ctx context.Context, server string) error {
	return a.gw.ResumeUpstream(ctx, server)
}

func (a adminAPI) Reload(ctx context.Context) (string, error) {
	next, err := a.gw.Plane.Reload(ctx)
	if err != nil {
		return "", err
	}
	return next.Version, nil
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
	shutdown, metricsHandler, err := audit.StartTelemetry(ctx, audit.TelemetryOptions{OTLP: cfg.Telemetry, Prometheus: cfg.Metrics != nil})
	if err != nil {
		return err
	}
	if cfg.Metrics != nil {
		stop, err := serveMetrics(ctx, cfg.Metrics, metricsHandler, logger)
		if err != nil {
			return err
		}
		defer stop()
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := shutdown(ctx); err != nil {
			logger.Warn("telemetry shutdown failed")
		}
	}()
	sink, closeAudit, err := OpenAudit(cfg)
	if err != nil {
		return err
	}
	defer closeAudit()
	if cfg.Listen != "" {
		return RunHTTP(ctx, cfg, sink, logger, opts)
	}
	return Run(ctx, cfg, sink, logger, &mcp.StdioTransport{})
}
