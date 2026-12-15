package ingress

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Planes name who a credential chain authenticates, for challenges, logs
// and rate limits.
const (
	planeAgent    = "agent"
	planeReviewer = "reviewer"
	planeObserve  = "observe"
	planeAdmin    = "admin"
	planeRequest  = "requester"
)

// SessionHeader lets a client keep one pseudonym session across stateless
// HTTP requests. It is scoped to the authenticated subject, so a client can
// never join another principal's session.
const SessionHeader = broker.HeaderSession

var sessionValue = regexp.MustCompile(`^[A-Za-z0-9._-]{8,128}$`)

// AdminAPI is the control plane as the admin routes see it.
type AdminAPI interface {
	Snapshot(ctx context.Context) map[string]any
	// Status reports downstream health, circuit breakers and drift pauses.
	Status(ctx context.Context) any
	Reload(ctx context.Context) (version string, err error)
	// ResumeUpstream clears shared drift marks after an operator reviewed them.
	ResumeUpstream(ctx context.Context, server string) error
}

// ExportReview is the tool review desk behind /exports. Approvals need the
// reviewer's TOTP.
type ExportReview interface {
	ListExports(ctx context.Context, state string) ([]broker.ToolReview, error)
	ApproveExport(ctx context.Context, id string, p broker.Principal, totp string) (broker.ToolReview, error)
	ApproveExports(ctx context.Context, ids []string, p broker.Principal, totp string) (broker.ReviewBatch, error)
	RejectExport(ctx context.Context, id string, p broker.Principal) (broker.ToolReview, error)
}

// HTTP serves Streamable HTTP for agents (the data plane) and the Headless
// review, JIT, admin and console routes (the management plane), on one
// port or, with AdminListen, on two.
//
// It is configuration, built as a literal; Handler and Listen copy it once
// and every route handler then shares that copy through a pointer. Fields
// are grouped by the plane they configure.
type HTTP struct {
	// ---- Data plane: /mcp, probes, A2A and LLM gateways ----

	Agent  broker.AuthN
	Server *mcp.Server
	// MCPSessions enables registered MCP HTTP sessions for artifact delivery.
	MCPSessions broker.MCPSessionStore
	Ready       func(context.Context) error
	// Resource, when set, publishes OAuth protected resource metadata
	// (RFC 9728) for /mcp, so MCP clients can discover the authorization
	// server from a 401 instead of being configured by hand.
	Resource *ProtectedResource
	// A2A and LLM mount the optional modular protocol gateways when non-nil.
	A2A http.Handler
	LLM http.Handler

	// ---- Management plane: review, JIT, exports, admin, accounts ----

	Reviewer  broker.AuthN // nil disables the review routes
	AdminAuth broker.AuthN // nil disables the admin routes
	// Requester authenticates self-service (/access, /account): any user,
	// with no reviewer role needed. nil disables the routes.
	Requester broker.AuthN
	Plans     broker.PlanDesk
	Grants    broker.GrantDesk // nil disables the JIT window routes
	// Exports reviews the downstream tools exposure rules match; nil
	// disables /exports.
	Exports ExportReview
	// Pending feeds GET /events, the console's live badge signals; nil
	// disables the route (the console then refreshes on load and focus).
	Pending    *broker.PendingHub
	Admin      AdminAPI
	Upstreams  UpstreamManager
	Governance GovernanceManager
	// AuditSearch backs GET /admin/audit; nil disables the route.
	AuditSearch func(ctx context.Context, q AuditQuery) ([]broker.AuditEvent, error)
	// Registry backs GET /registry for any signed-in user; nil disables it.
	Registry RegistrySource
	// Directory, APITokens and Security back /account and /admin/users; a
	// nil Directory disables them.
	Directory broker.AccountDirectory
	APITokens broker.TokenManager
	Security  broker.AccountSecurity
	// TOTP checks the administrator's own code before a password or TOTP
	// reset of another user; nil refuses those resets.
	TOTP TOTPChecker
	// UserOptions lists the roles, environments and namespaces the
	// configuration mentions, for the user editor.
	UserOptions func() UserOptions
	// AdminListen, when set, serves the management plane on its own
	// listener and leaves only /mcp and the probes on the main address.
	AdminListen string

	// ---- Console and authorization server ----

	// UI mounts the embedded management console at /ui (`serve --ui`).
	UI bool
	// UIAuth is the console sign-in (with UI only): the management routes
	// then also accept its encrypted session cookie.
	UIAuth *UIAuth
	// OAuth is the built-in authorization server: public routes next to
	// /mcp, consent and the user's authorizations with the console (UI).
	OAuth broker.OAuthServer
	// OAuthConsoleURL is the origin of the console (consent page) when it
	// differs from the issuer; empty keeps the redirect relative.
	OAuthConsoleURL string

	// ---- Shared: audit, logging, limits, proxies ----

	Audit  broker.AuditSink
	Logger *slog.Logger
	// Limits are the per-principal request rates; zero fields take defaults.
	Limits RateLimits
	// SharedLimits enforces per-principal budgets across replicas (nil:
	// this process only).
	SharedLimits broker.Counter
	// TrustedProxies are the reverse proxies (addresses or CIDRs) whose
	// X-Forwarded-For names the client; nil trusts none, so a client
	// cannot pick its own address to dodge per-address rate limits.
	TrustedProxies []string
}

var ginInit sync.Once

// Shared HTTP headers, content types and auth scheme constants.
const (
	headerAuthorization  = "Authorization"
	bearerPrefix         = "Bearer "
	headerForwardedProto = "X-Forwarded-Proto"
	headerForwardedHost  = "X-Forwarded-Host"
	contentTypeForm      = "application/x-www-form-urlencoded"
	contentTypeJSON      = "application/json"
	contentTypeSSE       = "text/event-stream"
)

const principalCtxKeyName = "airlock.principal"

type principalCtxKey struct{}

func bearer(r *http.Request) string {
	value, _ := strings.CutPrefix(r.Header.Get(headerAuthorization), bearerPrefix)
	return value
}

func problem(c *gin.Context, status int, code, message string) {
	c.Abort()
	writeJSON(c, status, map[string]string{"error": code, "message": message})
}

// abortJSON writes v and stops the handler chain.
func abortJSON(c *gin.Context, status int, v any) {
	c.Abort()
	writeJSON(c, status, v)
}

// writeJSON is the one JSON response writer of this package: encoding/json/v2,
// like every request body it decodes, so responses and requests agree on
// field names and nil handling.
func writeJSON(c *gin.Context, status int, v any) {
	c.Header("Content-Type", "application/json; charset=utf-8")
	c.Status(status)
	if err := json.MarshalWrite(c.Writer, v); err != nil {
		_ = c.Error(err)
	}
}

// problemTOTPInvalid answers a rejected TOTP code: 401 on console sign-in,
// 403 when an otherwise authorized reviewer sent a bad code.
func problemTOTPInvalid(c *gin.Context, status int) {
	problem(c, status, "totp_invalid", "TOTP code missing, invalid or already used")
}

// problemTOTPUnavailable answers an enrollment the gateway cannot store.
func problemTOTPUnavailable(c *gin.Context) {
	problem(c, http.StatusServiceUnavailable, "totp_unavailable",
		"TOTP enrollment is unavailable: the gateway has no secretKey configured")
}

func (h *HTTP) logger() *slog.Logger {
	if h.Logger != nil {
		return h.Logger
	}
	return slog.New(slog.DiscardHandler)
}

func (h *HTTP) writeAudit(ctx context.Context, event broker.AuditEvent) error {
	if h.Audit == nil {
		return nil
	}
	if event.ClientIP == "" {
		event.ClientIP = broker.ClientIPFromContext(ctx)
	}
	return h.Audit.Write(ctx, event)
}

// Handler serves every route on one engine (no adminListen: development).
func (h HTTP) Handler() http.Handler {
	engine := h.engine()
	h.mountData(engine)
	h.mountManagement(engine)
	return engine
}

// DataHandler is the agent-facing plane: /mcp and the health probes only.
func (h HTTP) DataHandler() http.Handler {
	engine := h.engine()
	h.mountData(engine)
	return engine
}

// ManagementHandler is the review, admin and console plane (/approvals,
// /grants, /admin, /ui) plus the health probes; it never serves /mcp.
func (h HTTP) ManagementHandler() http.Handler {
	engine := h.engine()
	h.mountManagement(engine)
	return engine
}

// engine builds a Gin engine with recovery, access logs and the health
// probes. gin.Default is never used: its logger writes unstructured text to
// stdout, which stdio mode reserves for MCP.
func (h *HTTP) engine() *gin.Engine {
	ginInit.Do(func() {
		gin.SetMode(gin.ReleaseMode)
		gin.DefaultWriter, gin.DefaultErrorWriter = io.Discard, io.Discard
	})
	logger := h.logger()
	engine := gin.New()
	engine.ContextWithFallback = true
	engine.HandleMethodNotAllowed = true
	if err := engine.SetTrustedProxies(h.TrustedProxies); err != nil {
		logger.Error("invalid trusted proxies; trusting none", "error", err)
		_ = engine.SetTrustedProxies(nil)
	}
	engine.Use(gin.CustomRecoveryWithWriter(io.Discard, func(c *gin.Context, recovered any) {
		logger.Error("http handler panic", "path", c.FullPath(), "panic", recovered)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
	}), accessLog(logger), func(c *gin.Context) {
		c.Request = c.Request.WithContext(broker.WithClientIP(c.Request.Context(), c.ClientIP()))
		c.Next()
	})

	engine.GET("/healthz", func(c *gin.Context) { c.Status(http.StatusOK) })
	engine.GET("/readyz", func(c *gin.Context) {
		ctx, cancel := context.WithTimeout(c.Request.Context(), time.Second)
		defer cancel()
		if h.Ready != nil && h.Ready(ctx) != nil {
			c.Status(http.StatusServiceUnavailable)
			return
		}
		c.Status(http.StatusOK)
	})
	return engine
}

func (h *HTTP) authenticate(a broker.AuthN, plane string) gin.HandlerFunc {
	// The reviewer plane admits any reviewing role; each desk then decides
	// precisely (approver for plans and grants, break-glass for emergency plan approval).
	requiredRoles := planeRoles(plane)
	return func(c *gin.Context) {
		principal, err := h.resolvePrincipal(c.Request.Context(), c.Request, a, plane, requiredRoles)
		if err != nil {
			if plane == planeAgent {
				challenge := "Bearer"
				if h.Resource != nil {
					challenge += ` resource_metadata="` + h.Resource.MetadataURL() + `"`
				}
				c.Header("WWW-Authenticate", challenge)
			}
			problem(c, http.StatusUnauthorized, "unauthorized", "unauthorized")
			return
		}
		c.Set(principalCtxKeyName, principal)
		c.Next()
	}
}

// routeKey overrides c.FullPath() in the access log for routes dispatched
// inside a catch-all (the /ui/auth/* table).
const routeKey = "airlock.route"

func routeLabel(c *gin.Context) string {
	if r := c.GetString(routeKey); r != "" {
		return r
	}
	return c.FullPath()
}

// errUnauthorized is any failed plane authentication.
var errUnauthorized = errors.New("unauthorized")

// resolvePrincipal authenticates req for plane: the bearer token, or the
// console session cookie, then the plane's role and account-kind rules.
// Long-lived streams call it again to notice a logout or revocation.
func (h *HTTP) resolvePrincipal(
	ctx context.Context, req *http.Request, a broker.AuthN, plane string, requiredRoles []string,
) (broker.Principal, error) {
	if a == nil {
		return broker.Principal{}, errUnauthorized
	}
	token := bearer(req)
	var principal broker.Principal
	var err error
	if token == "" && plane != planeAgent && h.UI && h.UIAuth != nil {
		principal, err = h.UIAuth.principalFromCookie(ctx, req)
	} else {
		principal, err = a.Authenticate(ctx, token, nil)
	}
	if err != nil ||
		(plane != planeAgent && principal.AccountKind == broker.AccountKindService) ||
		(len(requiredRoles) > 0 &&
			!slices.ContainsFunc(requiredRoles, func(r string) bool { return slices.Contains(principal.Roles, r) })) {
		return broker.Principal{}, errUnauthorized
	}
	return principal, nil
}

// planeRoles are the roles a plane admits (any one of them).
func planeRoles(plane string) []string {
	switch plane {
	case planeReviewer:
		return []string{broker.RoleApprover, broker.RoleBreakGlass}
	case planeObserve:
		return []string{broker.RoleAdmin, broker.RoleAuditor}
	case planeAdmin:
		return []string{broker.RoleAdmin}
	}
	return nil
}

// requireRole admits only principals holding role, on top of the plane check.
func requireRole(role string) gin.HandlerFunc {
	return func(c *gin.Context) {
		p, _ := c.Get(principalCtxKeyName)
		principal, _ := p.(broker.Principal)
		if !slices.Contains(principal.Roles, role) {
			problem(c, http.StatusForbidden, "forbidden", "missing role "+role)
			return
		}
		c.Next()
	}
}

const maxSmallJSONBody = 4 << 10

func limitBody(bytes int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, bytes)
		c.Next()
	}
}

// accessLog writes structured request logs, skipping successful health probes.
// It logs the route template, never the raw path, headers or body.
func accessLog(logger *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		status := c.Writer.Status()
		if status == http.StatusOK {
			switch c.FullPath() {
			case "/healthz", "/readyz":
				return
			}
		}
		logger.Info(
			"http request",
			"method",
			c.Request.Method,
			"route",
			routeLabel(c),
			"status",
			status,
			"duration_ms",
			time.Since(start).Milliseconds(),
		)
	}
}
