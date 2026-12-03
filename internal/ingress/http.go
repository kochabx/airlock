package ingress

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"uuid"

	"airlock/internal/broker"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/time/rate"
)

// Approver is the subject recorded for the legacy single approver token.
const Approver = "configured-approver"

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

// HTTP serves Streamable HTTP for agents (the data plane) and the Headless
// review, JIT, admin and console routes (the management plane), on one
// port or, with AdminListen, on two.
type HTTP struct {
	Agent     broker.AuthN
	Reviewer  broker.AuthN // nil disables the review routes
	AdminAuth broker.AuthN // nil disables the admin routes
	Admin     AdminAPI
	Server    *mcp.Server
	Plans     broker.PlanDesk
	Grants    broker.GrantDesk // nil disables the JIT window routes
	Audit     broker.AuditSink
	Ready     func(context.Context) error
	TLS       *TLSFiles
	Logger    *slog.Logger
	// Per-principal request rates for the review and admin routes.
	ReviewRate, AdminRate rate.Limit
	// UI mounts the embedded management console at /ui (`serve --ui`).
	UI bool
	// UIAuth enables console SSO (with UI only): the review and admin
	// routes then also accept its encrypted session cookie.
	UIAuth *UIAuth
	// AuditSearch backs GET /admin/audit; nil disables the route.
	AuditSearch func(ctx context.Context, q AuditQuery) ([]any, error)
	// AdminListen, when set, serves the management plane on its own
	// listener and leaves only /mcp and the probes on the main address.
	AdminListen string
}

// AuditQuery is the read-only audit search contract of GET /admin/audit.
type AuditQuery struct {
	TraceID string `form:"traceId" binding:"omitempty,max=128"`
	Tool    string `form:"tool" binding:"omitempty,max=128"`
	Subject string `form:"subject" binding:"omitempty,max=128"`
	Outcome string `form:"outcome" binding:"omitempty,max=64"`
	PlanID  string `form:"planId" binding:"omitempty,max=64"`
	Limit   int    `form:"limit" binding:"omitempty,min=1,max=500"`
}

// ErrAuditUnsearchable means no local audit file is configured.
var ErrAuditUnsearchable = errors.New("audit log is not searchable on this gateway")

type TLSFiles struct {
	CertFile, KeyFile, ClientCAFile string
}

// Request contracts, validated by ShouldBind.
// GrantCreateRequest asks for a JIT access window.
type GrantCreateRequest struct {
	Subject     string   `json:"subject" binding:"required,max=128"`
	Environment string   `json:"environment" binding:"required,max=64"`
	Namespaces  []string `json:"namespaces" binding:"max=32,dive,required,max=253"`
	Upstreams   []string `json:"upstreams" binding:"max=32,dive,required,max=64"`
	TTLSeconds  int      `json:"ttlSeconds" binding:"required,min=60,max=86400"`
	Reason      string   `json:"reason" binding:"required,min=1,max=500"`
}

// GrantActionRequest is the optional body of approve and revoke.
type GrantActionRequest struct {
	TOTP string `json:"totp" binding:"omitempty,len=6,numeric"`
}

type PlanURI struct {
	ID string `uri:"id" binding:"required,uuid"`
}

// ReviewActionRequest is the optional body of approve and reject. TOTP is
// the reviewer's 6-digit code when the gateway requires one.
type ReviewActionRequest struct {
	Reason string `json:"reason" binding:"omitempty,max=500"`
	TOTP   string `json:"totp" binding:"omitempty,len=6,numeric"`
}

type BreakGlassRequest struct {
	Reason string `json:"reason" binding:"required,min=1,max=500"`
	TOTP   string `json:"totp" binding:"omitempty,len=6,numeric"`
}

// ListPlansQuery filters the review queue; ShouldBindQuery validates it.
type ListPlansQuery struct {
	State string `form:"state" binding:"omitempty,oneof=planned approved rejected expired executing succeeded failed unknown"`
	// A pointer, so an explicit limit=0 is validated instead of skipped.
	Limit *int   `form:"limit" binding:"omitempty,min=1,max=200"`
	Owner string `form:"owner" binding:"omitempty,max=128"`
	Tool  string `form:"tool" binding:"omitempty,max=128"`
}

type ResolveRequest struct {
	State       string `json:"state" binding:"required,oneof=succeeded failed"`
	ExecutionID string `json:"execution_id" binding:"omitempty,max=128"`
}

// strictJSON decodes with encoding/json/v2 and rejects unknown members, so
// extra fields cannot be smuggled past the contract; then it runs the
// binding validator. Gin's default JSON binding silently ignores them.
type strictJSON struct{ optional bool }

func (strictJSON) Name() string { return "json" }

func (b strictJSON) Bind(req *http.Request, obj any) error {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return err
	}
	return b.BindBody(body, obj)
}

func (b strictJSON) BindBody(body []byte, obj any) error {
	if len(bytes.TrimSpace(body)) == 0 {
		if !b.optional {
			return errors.New("request body is required")
		}
	} else if err := json.Unmarshal(body, obj, json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	return binding.Validator.ValidateStruct(obj)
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

// mountData adds the Streamable HTTP endpoint for agents.
func (h HTTP) mountData(engine *gin.Engine) {
	stream := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return h.Server }, &mcp.StreamableHTTPOptions{Stateless: true})
	// The SDK carries TokenInfo into every request handler; the principal
	// authenticated here rides along in TokenInfo.Extra.
	verified := auth.RequireBearerToken(func(ctx context.Context, _ string, r *http.Request) (*auth.TokenInfo, error) {
		p, ok := r.Context().Value(principalCtxKey{}).(broker.Principal)
		if !ok {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{UserID: p.Subject, Expiration: time.Now().Add(time.Hour), Extra: map[string]any{principalKey: p}}, nil
	}, nil)(stream)
	engine.Any("/mcp", h.authenticate(h.Agent, "agent"), func(c *gin.Context) {
		principal := c.MustGet(principalCtxKeyName).(broker.Principal)
		principal.SessionID = sessionID(c.Request, principal)
		principal.EphemeralSession = !sessionValue.MatchString(c.Request.Header.Get(SessionHeader))
		r := c.Request.WithContext(context.WithValue(c.Request.Context(), principalCtxKey{}, principal))
		// Replace the credential so it never travels further than this check.
		r.Header.Set("Authorization", "Bearer authenticated")
		r.Body = http.MaxBytesReader(c.Writer, r.Body, 1<<20)
		verified.ServeHTTP(c.Writer, r)
	})
}

// mountManagement adds the review, JIT, admin and console routes.
func (h HTTP) mountManagement(engine *gin.Engine) {
	logger := h.logger()
	protect := http.NewCrossOriginProtection()
	guards := func(a broker.AuthN, role string, perSecond rate.Limit) []gin.HandlerFunc {
		return []gin.HandlerFunc{h.authenticate(a, role), crossOrigin(protect), limitPerPrincipal(perSecond), noStore}
	}
	if h.Reviewer != nil && h.Plans != nil {
		review := engine.Group("/approvals", guards(h.Reviewer, "reviewer", or(h.ReviewRate, 5))...)
		review.GET("", h.listPlans)
		review.GET("/:id", h.viewPlan)
		review.POST("/:id", h.review("approve"))
		review.POST("/:id/reject", h.review("reject"))
		review.POST("/:id/break-glass", h.review("break_glass"))
		review.POST("/:id/resolve", h.review("resolve"))
	}
	if h.Reviewer != nil && h.Grants != nil {
		grants := engine.Group("/grants", guards(h.Reviewer, "reviewer", or(h.ReviewRate, 5))...)
		grants.GET("", h.listGrants)
		grants.POST("", h.requestGrant)
		grants.POST("/:id/approve", h.grantAction("approve"))
		grants.POST("/:id/revoke", h.grantAction("revoke"))
	}
	if h.AdminAuth != nil && h.Admin != nil {
		admin := engine.Group("/admin", guards(h.AdminAuth, "admin", or(h.AdminRate, 1))...)
		admin.GET("/snapshot", func(c *gin.Context) { c.JSON(http.StatusOK, h.Admin.Snapshot(c.Request.Context())) })
		admin.GET("/status", func(c *gin.Context) {
			c.Header("Content-Type", "application/json")
			c.Status(http.StatusOK)
			_ = json.MarshalWrite(c.Writer, h.Admin.Status(c.Request.Context()))
		})
		admin.POST("/upstreams/:upstream/resume", func(c *gin.Context) {
			var uri struct {
				Upstream string `uri:"upstream" binding:"required,max=64"`
			}
			if err := c.ShouldBindUri(&uri); err != nil {
				problem(c, http.StatusBadRequest, "invalid_request", "upstream name does not match the contract")
				return
			}
			if err := h.Admin.ResumeUpstream(c.Request.Context(), uri.Upstream); err != nil {
				logger.Error("upstream resume rejected", "error", err)
				problem(c, http.StatusNotFound, "not_found", "upstream not found or drift marks unavailable")
				return
			}
			c.Status(http.StatusNoContent)
		})
		if h.AuditSearch != nil {
			admin.GET("/audit", func(c *gin.Context) {
				var q AuditQuery
				if err := c.ShouldBindQuery(&q); err != nil {
					problem(c, http.StatusBadRequest, "invalid_request", "query parameters do not match the audit contract")
					return
				}
				if q.Limit == 0 {
					q.Limit = 100
				}
				events, err := h.AuditSearch(c.Request.Context(), q)
				switch {
				case errors.Is(err, ErrAuditUnsearchable):
					problem(c, http.StatusNotImplemented, "audit_unsearchable", err.Error())
					return
				case err != nil:
					logger.Error("audit search failed", "error", err)
					problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
					return
				}
				if events == nil {
					events = []any{}
				}
				c.Header("Content-Type", "application/json")
				c.Status(http.StatusOK)
				_ = json.MarshalWrite(c.Writer, map[string]any{"events": events})
			})
		}
		admin.POST("/reload", func(c *gin.Context) {
			version, err := h.Admin.Reload(c.Request.Context())
			if err != nil {
				logger.Error("configuration reload rejected", "error", err)
				problem(c, http.StatusUnprocessableEntity, "reload_rejected", "configuration reload was rejected; see gateway logs")
				return
			}
			c.JSON(http.StatusOK, gin.H{"version": version})
		})
	}
	if h.UI {
		mountUI(engine, protect, h.UIAuth)
	}
}

func or(r, fallback rate.Limit) rate.Limit {
	if r > 0 {
		return r
	}
	return fallback
}

// sessionID scopes pseudonym sessions. With the session header a client
// keeps stable pseudonyms across requests; without it every request gets
// a fresh session, so stateless calls never share one long-lived salt.
func sessionID(r *http.Request, p broker.Principal) string {
	if value := r.Header.Get(SessionHeader); sessionValue.MatchString(value) {
		return p.Subject + "/" + value
	}
	return p.Subject + "/request-" + uuid.NewV7().String()
}

func (h HTTP) authenticate(a broker.AuthN, role string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if a == nil {
			problem(c, http.StatusUnauthorized, "unauthorized", "unauthorized")
			return
		}
		token := bearer(c.Request)
		var principal broker.Principal
		var err error
		if token == "" && role != "agent" && h.UI && h.UIAuth != nil {
			// Console SSO: the cookie's access token goes through the same
			// chain (signature, expiry, role filter) as a bearer token.
			// These routes also run CrossOriginProtection.
			principal, err = h.UIAuth.principalFromCookie(c.Request.Context(), c.Request, a)
		} else {
			principal, err = a.Authenticate(c.Request.Context(), token, metadata(c.Request))
		}
		if err != nil {
			if role == "agent" {
				c.Header("WWW-Authenticate", "Bearer")
			}
			problem(c, http.StatusUnauthorized, "unauthorized", "unauthorized")
			return
		}
		c.Set(principalCtxKeyName, principal)
		c.Next()
	}
}

// crossOrigin rejects browser requests forged from another origin
// (Sec-Fetch-Site / Origin checks); non-browser clients are unaffected.
func crossOrigin(protect *http.CrossOriginProtection) gin.HandlerFunc {
	return func(c *gin.Context) {
		if err := protect.Check(c.Request); err != nil {
			problem(c, http.StatusForbidden, "cross_origin_rejected", "cross-origin request rejected")
			return
		}
		c.Next()
	}
}

// limitPerPrincipal gives every authenticated principal its own bucket.
func limitPerPrincipal(perSecond rate.Limit) gin.HandlerFunc {
	var mu sync.Mutex
	buckets := map[string]*rate.Limiter{}
	burst := max(1, int(perSecond*2))
	return func(c *gin.Context) {
		subject := c.MustGet(principalCtxKeyName).(broker.Principal).Subject
		mu.Lock()
		bucket, ok := buckets[subject]
		if !ok {
			bucket = rate.NewLimiter(perSecond, burst)
			buckets[subject] = bucket
		}
		mu.Unlock()
		if !bucket.Allow() {
			problem(c, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		c.Next()
	}
}

func noStore(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Next()
}

// accessLog writes one structured line per request. It logs the route
// template, not the raw path, and never headers or bodies.
func accessLog(logger *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		logger.Info("http request", "method", c.Request.Method, "route", c.FullPath(), "status", c.Writer.Status(), "duration_ms", time.Since(start).Milliseconds())
	}
}

func (h HTTP) listPlans(c *gin.Context) {
	var query ListPlansQuery
	if err := c.ShouldBindQuery(&query); err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "query parameters do not match the list contract")
		return
	}
	limit := 0
	if query.Limit != nil {
		limit = *query.Limit
	}
	plans, err := h.Plans.List(c.Request.Context(), broker.PlanQuery{State: query.State, Owner: query.Owner, Tool: query.Tool, Limit: limit})
	if err != nil {
		h.logger().Error("list plans failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	if plans == nil {
		plans = []any{}
	}
	c.Header("Content-Type", "application/json")
	c.Status(http.StatusOK)
	_ = json.MarshalWrite(c.Writer, map[string]any{"plans": plans})
}

func (h HTTP) viewPlan(c *gin.Context) {
	var uri PlanURI
	if err := c.ShouldBindUri(&uri); err != nil {
		problem(c, http.StatusNotFound, "not_found", "plan not found")
		return
	}
	plan, err := h.Plans.View(c.Request.Context(), uri.ID)
	if err != nil {
		problem(c, http.StatusNotFound, "not_found", "plan not found")
		return
	}
	c.Header("Content-Type", "application/json")
	c.Status(http.StatusOK)
	_ = json.MarshalWrite(c.Writer, plan)
}

func (h HTTP) review(action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var uri PlanURI
		if err := c.ShouldBindUri(&uri); err != nil {
			problem(c, http.StatusNotFound, "not_found", "plan not found")
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
		var reason, state, executionID, totp string
		var err error
		switch action {
		case "break_glass":
			var body BreakGlassRequest
			err = c.ShouldBindWith(&body, strictJSON{})
			reason, totp = body.Reason, body.TOTP
		case "resolve":
			var body ResolveRequest
			err = c.ShouldBindWith(&body, strictJSON{})
			state, executionID = body.State, body.ExecutionID
		default:
			var body ReviewActionRequest
			err = c.ShouldBindWith(&body, strictJSON{optional: true})
			reason, totp = body.Reason, body.TOTP
		}
		if err != nil {
			problem(c, http.StatusBadRequest, "invalid_request", "request body does not match the "+strings.ReplaceAll(action, "_", "-")+" contract")
			return
		}
		reviewer := c.MustGet(principalCtxKeyName).(broker.Principal)
		ctx := c.Request.Context()
		decision := string(broker.DecisionAllow)
		if action == "reject" {
			decision = string(broker.DecisionDeny)
		}
		event := broker.AuditEvent{Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: reviewer.Subject, Agent: "reviewer", Tool: action + "_plan", PlanID: uri.ID, Decision: decision, Reason: reason, Result: "review_intent"}
		if err := h.Audit.Write(ctx, event); err != nil {
			problem(c, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
			return
		}
		switch action {
		case "approve":
			err = h.Plans.Approve(ctx, uri.ID, reviewer, totp)
		case "reject":
			err = h.Plans.Reject(ctx, uri.ID, reviewer)
		case "break_glass":
			err = h.Plans.BreakGlass(ctx, uri.ID, reviewer, reason, totp)
		case "resolve":
			err = h.Plans.Resolve(ctx, uri.ID, state, executionID)
		}
		if errors.Is(err, broker.ErrTOTPInvalid) {
			// Record the failed second factor; the code itself is never logged.
			event.Decision, event.Result, event.Reason = string(broker.DecisionDeny), "totp_rejected", ""
			event.Time = time.Now().UTC()
			_ = h.Audit.Write(ctx, event)
		}
		switch {
		case errors.Is(err, broker.ErrTOTPInvalid):
			problem(c, http.StatusForbidden, "totp_invalid", "TOTP code missing, invalid or already used")
		case errors.Is(err, broker.ErrPlanNotFound):
			problem(c, http.StatusNotFound, "not_found", "plan not found")
		case errors.Is(err, broker.ErrReviewDenied):
			problem(c, http.StatusForbidden, "forbidden", "reviewer may not take this action")
		case err != nil:
			problem(c, http.StatusConflict, "conflict", "plan cannot be reviewed in its current state")
		default:
			c.Status(http.StatusNoContent)
		}
	}
}

// Listen serves until ctx ends, then shuts down gracefully. With
// AdminListen the data and management planes run on separate servers that
// start and stop together: if either fails, both shut down.
func (h HTTP) Listen(ctx context.Context, addr string) error {
	tlsConfig, err := h.tlsConfig()
	if err != nil {
		return err
	}
	if h.AdminListen == "" {
		return serve(ctx, newServer(addr, h.Handler(), tlsConfig))
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	servers := []*http.Server{newServer(addr, h.DataHandler(), tlsConfig), newServer(h.AdminListen, h.ManagementHandler(), tlsConfig)}
	errs := make(chan error, len(servers))
	for _, server := range servers {
		go func() {
			err := serve(ctx, server)
			cancel()
			errs <- err
		}()
	}
	var all []error
	for range servers {
		all = append(all, <-errs)
	}
	return errors.Join(all...)
}

func newServer(addr string, handler http.Handler, config *tls.Config) *http.Server {
	return &http.Server{Addr: addr, Handler: handler, TLSConfig: config, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, WriteTimeout: 5 * time.Minute}
}

// tlsConfig is shared by both listeners; nil means plaintext.
func (h HTTP) tlsConfig() (*tls.Config, error) {
	if h.TLS == nil {
		return nil, nil
	}
	// The certificate is re-read when its files change (cert-manager
	// rotation) without restarting the listener.
	pair, err := broker.LoadKeyPair(h.TLS.CertFile, h.TLS.KeyFile)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: pair.GetCertificate}
	if h.TLS.ClientCAFile != "" {
		pem, err := os.ReadFile(h.TLS.ClientCAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid client CA file")
		}
		// Certificates are optional so bearer clients still work; any
		// certificate presented must chain to the client CA.
		config.ClientCAs, config.ClientAuth = pool, tls.VerifyClientCertIfGiven
	}
	return config, nil
}

// serve runs one server until ctx ends, then shuts it down gracefully.
func serve(ctx context.Context, server *http.Server) error {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
	})
	var err error
	if server.TLSConfig != nil {
		err = server.ListenAndServeTLS("", "")
	} else {
		err = server.ListenAndServe()
	}
	if !stop() {
		<-done
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
