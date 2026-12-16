package httpserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"golang.org/x/time/rate"
)

// Shared HTTP headers, content types and auth scheme constants.
const (
	HeaderAuthorization  = "Authorization"
	BearerPrefix         = "Bearer "
	headerForwardedProto = "X-Forwarded-Proto"
	headerForwardedHost  = "X-Forwarded-Host"
	ContentTypeForm      = "application/x-www-form-urlencoded"
	contentTypeForm      = ContentTypeForm
	ContentTypeJSON      = "application/json"
	contentTypeJSON      = ContentTypeJSON
	AuditTOTPRejected    = "totp_rejected"

	MaxSmallJSONBody    = 4 << 10
	principalCtxKeyName = "airlock.principal"
	routeKey            = "airlock.route"
)

// These error codes are part of the HTTP response contract.
const (
	CodeInvalidRequest     = "invalid_request"
	CodeNotFound           = "not_found"
	CodeInternalError      = "internal_error"
	CodeConflict           = "conflict"
	CodeAuditUnavailable   = "audit_unavailable"
	CodeRateLimited        = "rate_limited"
	CodeUnavailable        = "unavailable"
	CodeForbidden          = "forbidden"
	CodeUnauthorized       = "unauthorized"
	CodeTOTPUnavailable    = "totp_unavailable"
	CodeMethodNotAllowed   = "method_not_allowed"
	CodeInvalidCredentials = "invalid_credentials"
	CodeTOTPInvalid        = "totp_invalid"
)

type principalCtxKey struct{}

// Runtime exposes shared HTTP infrastructure to mounted admin and console planes.
type Runtime struct {
	server   *Server
	protect  *http.CrossOriginProtection
	limiters map[string]gin.HandlerFunc
}

// NewRuntime builds a Runtime for mounting management and console routes.
func NewRuntime(s *Server) *Runtime {
	protect := http.NewCrossOriginProtection()
	limits := s.Shared.Limits.WithDefaults()
	return &Runtime{
		server:  s,
		protect: protect,
		limiters: map[string]gin.HandlerFunc{
			PlaneReviewer: LimitPerPrincipal(PlaneReviewer, limits.Review, s.Shared.SharedLimits),
			PlaneRequest:  LimitPerPrincipal(PlaneRequest, limits.Review, s.Shared.SharedLimits),
			PlaneObserve:  LimitPerPrincipal(PlaneObserve, limits.Admin, s.Shared.SharedLimits),
			PlaneAdmin:    LimitPerPrincipal(PlaneAdmin, limits.Admin, s.Shared.SharedLimits),
		},
	}
}

func (rt *Runtime) Protect() *http.CrossOriginProtection { return rt.protect }
func (rt *Runtime) Limiter(plane string) gin.HandlerFunc { return rt.limiters[plane] }
func (rt *Runtime) Logger() *slog.Logger                 { return rt.server.logger() }
func (rt *Runtime) SharedLimits() broker.Counter         { return rt.server.Shared.SharedLimits }
func (rt *Runtime) UIEnabled() bool                    { return rt.server.Console.UI }
func (rt *Runtime) CookieAuth() CookieAuth             { return rt.server.Console.CookieAuth }

func (rt *Runtime) Authenticate(a broker.AuthN, plane string) gin.HandlerFunc {
	return rt.server.authenticate(a, plane)
}

func (rt *Runtime) Guards(a broker.AuthN, plane string) []gin.HandlerFunc {
	return []gin.HandlerFunc{rt.server.authenticate(a, plane), CrossOrigin(rt.protect), rt.limiters[plane], NoStore}
}

func (rt *Runtime) WriteAudit(ctx context.Context, event broker.AuditEvent) error {
	return rt.server.writeAudit(ctx, event)
}

func (rt *Runtime) ResolvePrincipal(
	ctx context.Context, req *http.Request, a broker.AuthN, plane string, requiredRoles []string,
) (broker.Principal, error) {
	return rt.server.resolvePrincipal(ctx, req, a, plane, requiredRoles)
}

// Actor returns the authenticated principal for the current request.
func Actor(c *gin.Context) broker.Principal {
	return c.MustGet(principalCtxKeyName).(broker.Principal)
}

// SetRouteLabel overrides c.FullPath() in access logs for catch-all routes.
func SetRouteLabel(c *gin.Context, label string) {
	c.Set(routeKey, label)
}

// AbortJSON writes v and stops the handler chain.
func AbortJSON(c *gin.Context, status int, v any) {
	c.Abort()
	WriteJSON(c, status, v)
}

// WriteJSON writes JSON using encoding/json/v2.
func WriteJSON(c *gin.Context, status int, v any) {
	c.Header("Content-Type", contentTypeJSON+"; charset=utf-8")
	c.Status(status)
	if err := json.MarshalWrite(c.Writer, v); err != nil {
		_ = c.Error(err)
	}
}

func Problem(c *gin.Context, status int, code, message string) {
	c.Abort()
	WriteJSON(c, status, map[string]string{"error": code, "message": message})
}

func ProblemInternal(c *gin.Context) {
	Problem(c, http.StatusInternalServerError, CodeInternalError, "internal gateway error")
}

func ProblemAuditUnavailable(c *gin.Context) {
	Problem(c, http.StatusServiceUnavailable, CodeAuditUnavailable, "audit unavailable")
}

// ProblemTOTPInvalid answers a rejected TOTP code: 401 on console sign-in,
// 403 when an otherwise authorized reviewer sent a bad code.
func ProblemTOTPInvalid(c *gin.Context, status int) {
	Problem(c, status, CodeTOTPInvalid, "TOTP code missing, invalid or already used")
}

// ProblemTOTPUnavailable answers an enrollment the gateway cannot store.
func ProblemTOTPUnavailable(c *gin.Context) {
	Problem(c, http.StatusServiceUnavailable, CodeTOTPUnavailable,
		"TOTP enrollment is unavailable: the gateway has no secretKey configured")
}

func LimitBody(bytes int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, bytes)
		c.Next()
	}
}

func NoStore(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Next()
}

// CrossOrigin rejects browser requests forged from another origin
// (Sec-Fetch-Site / Origin checks); non-browser clients are unaffected.
func CrossOrigin(protect *http.CrossOriginProtection) gin.HandlerFunc {
	return func(c *gin.Context) {
		if err := protect.Check(c.Request); err != nil {
			Problem(c, http.StatusForbidden, "cross_origin_rejected", "cross-origin request rejected")
			return
		}
		c.Next()
	}
}

// RequireRole admits only principals holding role, on top of the plane check.
func RequireRole(role string) gin.HandlerFunc {
	return func(c *gin.Context) {
		p, _ := c.Get(principalCtxKeyName)
		principal, _ := p.(broker.Principal)
		if !slices.Contains(principal.SystemRoles, role) {
			Problem(c, http.StatusForbidden, CodeForbidden, "missing role "+role)
			return
		}
		c.Next()
	}
}

// StrictJSON decodes with encoding/json/v2 and rejects unknown members.
type StrictJSON struct{ Optional bool }

func (StrictJSON) Name() string { return "json" }

func (b StrictJSON) Bind(req *http.Request, obj any) error {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return err
	}
	return b.BindBody(body, obj)
}

func (b StrictJSON) BindBody(body []byte, obj any) error {
	if len(bytes.TrimSpace(body)) == 0 {
		if !b.Optional {
			return errors.New("request body is required")
		}
	} else if err := json.Unmarshal(body, obj, json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	return binding.Validator.ValidateStruct(obj)
}

// SharedWindow is the fixed window over which burst requests average out to every.
func SharedWindow(every rate.Limit, burst int) time.Duration {
	if every <= 0 {
		return time.Hour
	}
	return max(time.Second, time.Duration(float64(burst)/float64(every)*float64(time.Second)))
}

// LimitPerPrincipal gives every authenticated principal its own budget on a plane.
func LimitPerPrincipal(plane string, perSecond rate.Limit, shared broker.Counter) gin.HandlerFunc {
	burst := max(4, int(perSecond*4))
	window := SharedWindow(perSecond, burst)
	allow := func(c *gin.Context, subject string) bool {
		n, err := broker.IncrWindow(c.Request.Context(), shared, "ratelimit:"+plane+":"+subject, window)
		return err == nil && n <= int64(burst)
	}
	if shared == nil {
		local := &Buckets{Every: perSecond, Burst: burst}
		allow = func(_ *gin.Context, subject string) bool { return local.Allow(subject) }
	}
	return func(c *gin.Context) {
		subject := Actor(c).Subject
		if !allow(c, subject) {
			Problem(c, http.StatusTooManyRequests, CodeRateLimited, "too many requests")
			return
		}
		c.Next()
	}
}

const (
	MaxBuckets = 10000
	maxBuckets = MaxBuckets
)

// Buckets is a bounded table of token buckets.
type Buckets struct {
	Every rate.Limit
	Burst int

	mu    sync.Mutex
	table map[string]*rate.Limiter
	swept time.Time
}

// Len returns the number of tracked keys in the table.
func (b *Buckets) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.table)
}

func (b *Buckets) Allow(keys ...string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if b.table == nil {
		b.table, b.swept = map[string]*rate.Limiter{}, now
	}
	if len(b.table)+len(keys) > maxBuckets || now.Sub(b.swept) > time.Hour {
		for key, l := range b.table {
			if l.TokensAt(now) >= float64(b.Burst) {
				delete(b.table, key)
			}
		}
		b.swept = now
	}
	limiters := make([]*rate.Limiter, 0, len(keys))
	for _, key := range keys {
		l, found := b.table[key]
		if !found {
			if len(b.table) >= maxBuckets {
				return false
			}
			l = rate.NewLimiter(b.Every, b.Burst)
			b.table[key] = l
		}
		if l.TokensAt(now) < 1 {
			return false
		}
		limiters = append(limiters, l)
	}
	for _, l := range limiters {
		l.AllowN(now, 1)
	}
	return true
}

// RandomToken returns a 256-bit URL-safe random token.
func RandomToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// PlaneRoles are the roles a plane admits (any one of them).
func PlaneRoles(plane string) []string {
	switch plane {
	case PlaneReviewer:
		return []string{iam.RoleApprover, iam.RoleBreakGlass}
	case PlaneObserve:
		return []string{iam.RoleAdmin, iam.RoleAuditor}
	case PlaneAdmin:
		return []string{iam.RoleAdmin}
	}
	return nil
}

func bearer(r *http.Request) string {
	value, _ := strings.CutPrefix(r.Header.Get(HeaderAuthorization), BearerPrefix)
	return value
}
