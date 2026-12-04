package ingress

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"airlock/internal/broker"
	"github.com/gin-gonic/gin"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Planes name who a credential chain authenticates, for challenges, logs
// and rate limits.
const (
	planeAgent    = "agent"
	planeReviewer = "reviewer"
	planeAdmin    = "admin"
	planeRequest  = "requester"
)

// SessionHeader lets a client keep one pseudonym session across stateless
// HTTP requests. It is scoped to the authenticated subject, so a client can
// never join another principal's session.
const SessionHeader = "X-Airlock-Session"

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
	DiscoverExports(ctx context.Context) (any, error)
	ApproveExport(ctx context.Context, id string, p broker.Principal, totp string) (broker.ToolReview, error)
	ApproveExports(ctx context.Context, ids []string, p broker.Principal, totp string) (broker.ReviewBatch, error)
	// PruneExports deletes records no exposure rule matches any more.
	PruneExports(ctx context.Context) (int, error)
	// ExportSnapshot returns the approved descriptors as a review snapshot.
	ExportSnapshot(ctx context.Context) (any, error)
	RejectExport(ctx context.Context, id string, p broker.Principal) (broker.ToolReview, error)
}

// HTTP serves Streamable HTTP for agents (the data plane) and the Headless
// review, JIT, admin and console routes (the management plane), on one
// port or, with AdminListen, on two.
type HTTP struct {
	Agent     broker.AuthN
	Reviewer  broker.AuthN // nil disables the review routes
	AdminAuth broker.AuthN // nil disables the admin routes
	// Requester authenticates self-service (/access, /account): any user,
	// with no reviewer role needed. nil disables the routes.
	Requester broker.AuthN
	// Accounts backs /account and /admin/users; nil disables them.
	Accounts broker.AccountStore
	// UserOptions lists the roles, environments and namespaces the
	// configuration mentions, for the user editor.
	UserOptions func() UserOptions
	Admin       AdminAPI
	Server      *mcp.Server
	Plans       broker.PlanDesk
	Grants      broker.GrantDesk // nil disables the JIT window routes
	// Exports reviews the downstream tools exposure rules match; nil
	// disables /exports.
	Exports ExportReview
	Audit   broker.AuditSink
	Ready   func(context.Context) error
	TLS     *TLSFiles
	Logger  *slog.Logger
	// Limits are the per-principal request rates; zero fields take defaults.
	Limits RateLimits
	// UI mounts the embedded management console at /ui (`serve --ui`).
	UI bool
	// UIAuth is the console sign-in (with UI only): the management routes
	// then also accept its encrypted session cookie.
	UIAuth *UIAuth
	// AuditSearch backs GET /admin/audit; nil disables the route.
	AuditSearch func(ctx context.Context, q AuditQuery) ([]any, error)
	// TrustedProxies are the reverse proxies (addresses or CIDRs) whose
	// X-Forwarded-For names the client; nil trusts none, so a client
	// cannot pick its own address to dodge per-address rate limits.
	TrustedProxies []string
	// AdminListen, when set, serves the management plane on its own
	// listener and leaves only /mcp and the probes on the main address.
	AdminListen string
	// Resource, when set, publishes OAuth protected resource metadata
	// (RFC 9728) for /mcp, so MCP clients can discover the authorization
	// server from a 401 instead of being configured by hand.
	Resource *ProtectedResource
}

var ginInit sync.Once

const principalCtxKeyName = "airlock.principal"

type principalCtxKey struct{}

func bearer(r *http.Request) string {
	value, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return value
}

// metadata exposes the verified client certificate to authenticators.
func metadata(r *http.Request) map[string]string {
	md := map[string]string{}
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
		md["tls_common_name"] = r.TLS.VerifiedChains[0][0].Subject.CommonName
	}
	return md
}

func problem(c *gin.Context, status int, code, message string) {
	c.AbortWithStatusJSON(status, gin.H{"error": code, "message": message})
}

// problemTOTPInvalid answers a rejected TOTP code: 401 on console sign-in,
// 403 when an otherwise authorized reviewer sent a bad code.
func problemTOTPInvalid(c *gin.Context, status int) {
	problem(c, status, "totp_invalid", "TOTP code missing, invalid or already used")
}

// problemTOTPUnavailable answers an enrollment the gateway cannot store.
func problemTOTPUnavailable(c *gin.Context) {
	problem(c, http.StatusServiceUnavailable, "totp_unavailable",
		"TOTP enrollment is unavailable: the gateway has no approval.encryptionKey configured")
}

func (h HTTP) logger() *slog.Logger {
	if h.Logger != nil {
		return h.Logger
	}
	return slog.New(slog.DiscardHandler)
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
func (h HTTP) engine() *gin.Engine {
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
	}), accessLog(logger))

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

func (h HTTP) authenticate(a broker.AuthN, plane string) gin.HandlerFunc {
	var requiredRole string
	switch plane {
	case planeReviewer:
		requiredRole = broker.RoleApprover
	case planeAdmin:
		requiredRole = broker.RoleAdmin
	}
	return func(c *gin.Context) {
		if a == nil {
			problem(c, http.StatusUnauthorized, "unauthorized", "unauthorized")
			return
		}
		token := bearer(c.Request)
		var principal broker.Principal
		var err error
		if token == "" && plane != planeAgent && h.UI && h.UIAuth != nil {
			principal, err = h.UIAuth.principalFromCookie(c.Request.Context(), c.Request)
		} else {
			principal, err = a.Authenticate(c.Request.Context(), token, metadata(c.Request))
		}
		if err != nil ||
			(plane != planeAgent && principal.AccountKind == broker.AccountKindService) ||
			(requiredRole != "" && !slices.Contains(principal.Roles, requiredRole)) {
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

const maxSmallJSONBody = 4 << 10

func limitBody(bytes int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, bytes)
		c.Next()
	}
}

// accessLog writes one structured line per request. It logs the route
// template, not the raw path, and never headers or bodies.
func accessLog(logger *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		logger.Info(
			"http request",
			"method",
			c.Request.Method,
			"route",
			c.FullPath(),
			"status",
			c.Writer.Status(),
			"duration_ms",
			time.Since(start).Milliseconds(),
		)
	}
}
