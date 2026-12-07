package ingress

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/kochabx/airlock/internal/broker"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

// OAuth 2.1 routes of the built-in authorization server.
//
// Public, on the data plane next to /mcp (clients reach them at the issuer):
// metadata, registration, the authorization entry point, token and
// revocation. On the management plane, with the console session: the
// consent API behind the console's consent page, and the signed-in user's
// own authorizations.

var (
	errFormBody = &broker.OAuthError{
		Code: "invalid_request", Description: "body must be application/x-www-form-urlencoded", Status: http.StatusBadRequest,
	}
	errClientMetadata = &broker.OAuthError{
		Code: "invalid_client_metadata", Description: "body must be JSON client metadata", Status: http.StatusBadRequest,
	}
	errAuthorizeRequest = &broker.OAuthError{
		Code: "invalid_request", Description: "malformed authorization request", Status: http.StatusBadRequest,
	}
)

const (
	wellKnownAuthServer = "/.well-known/oauth-authorization-server"
	maxOAuthBody        = 16 << 10
)

// oauthLimits slow registration and token guessing per client address.
type oauthLimits struct {
	once                          sync.Once
	register, exchange, authorize buckets
}

func (l *oauthLimits) init() {
	l.once.Do(func() {
		l.register.every, l.register.burst = rate.Limit(20.0/3600), 5
		l.exchange.every, l.exchange.burst = rate.Limit(1), 20
		// authorize may fetch a client metadata document: bound it too.
		l.authorize.every, l.authorize.burst = rate.Limit(1), 30
	})
}

func (h *HTTP) limitOAuth(limits *oauthLimits, b func(*oauthLimits) *buckets, key string) gin.HandlerFunc {
	return func(c *gin.Context) {
		limits.init()
		var ok bool
		if h.SharedLimits != nil {
			// Same rate and burst as the local bucket (see sharedWindow).
			bk := b(limits)
			bucketKey := "oauth:" + key + ":" + c.ClientIP()
			n, err := broker.IncrWindow(c.Request.Context(), h.SharedLimits, bucketKey, sharedWindow(bk.every, bk.burst))
			ok = err == nil && n <= int64(bk.burst)
		} else {
			ok = b(limits).allow(key + ":" + c.ClientIP())
		}
		if !ok {
			oauthFail(c, &broker.OAuthError{Code: "slow_down", Description: "too many requests", Status: http.StatusTooManyRequests})
			return
		}
		c.Next()
	}
}

// oauthFail answers with an RFC 6749 error body.
func oauthFail(c *gin.Context, err error) {
	var e *broker.OAuthError
	if !errors.As(err, &e) {
		e = &broker.OAuthError{Code: "server_error", Description: "the authorization server failed", Status: http.StatusInternalServerError}
	}
	c.Header("Cache-Control", "no-store")
	abortJSON(c, e.Status, e)
}

// mountOAuthPublic adds the public authorization server routes.
func (h *HTTP) mountOAuthPublic(engine *gin.Engine) {
	o := h.OAuth
	limits := &oauthLimits{}
	engine.GET(wellKnownAuthServer, func(c *gin.Context) {
		c.Header("Cache-Control", "public, max-age=3600")
		writeJSON(c, http.StatusOK, o.Metadata())
	})
	engine.POST("/oauth/register", h.limitOAuth(limits, func(l *oauthLimits) *buckets { return &l.register }, "register"),
		limitBody(maxOAuthBody), func(c *gin.Context) {
			raw, err := io.ReadAll(c.Request.Body)
			var req broker.OAuthRegisterRequest
			if err != nil || json.Unmarshal(raw, &req) != nil {
				oauthFail(c, errClientMetadata)
				return
			}
			res, err := o.Register(c.Request.Context(), req)
			if err != nil {
				oauthFail(c, err)
				return
			}
			c.Header("Cache-Control", "no-store")
			writeJSON(c, http.StatusCreated, res)
		})
	engine.GET("/oauth/authorize", h.limitOAuth(limits, func(l *oauthLimits) *buckets { return &l.authorize }, "authorize"),
		h.authorizeEntry)
	engine.POST("/oauth/token", h.limitOAuth(limits, func(l *oauthLimits) *buckets { return &l.exchange }, "token"),
		limitBody(maxOAuthBody), func(c *gin.Context) {
			var req broker.OAuthTokenRequest
			if err := c.ShouldBindWith(&req, formBinding{}); err != nil {
				oauthFail(c, errFormBody)
				return
			}
			res, err := o.Token(c.Request.Context(), req)
			if err != nil {
				oauthFail(c, err)
				return
			}
			c.Header("Cache-Control", "no-store")
			c.Header("Pragma", "no-cache")
			writeJSON(c, http.StatusOK, res)
		})
	engine.POST("/oauth/revoke", h.limitOAuth(limits, func(l *oauthLimits) *buckets { return &l.exchange }, "revoke"),
		limitBody(maxOAuthBody), func(c *gin.Context) {
			if err := c.Request.ParseForm(); err != nil {
				oauthFail(c, errFormBody)
				return
			}
			if err := o.Revoke(c.Request.Context(), c.Request.PostForm.Get("token"), c.Request.PostForm.Get("client_id")); err != nil {
				oauthFail(c, err)
				return
			}
			c.Status(http.StatusOK)
		})
}

// formBinding binds an urlencoded body only (never the query string).
type formBinding struct{}

func (formBinding) Name() string { return "oauth-form" }

func (formBinding) Bind(r *http.Request, obj any) error {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		return errors.New("form body required")
	}
	if err := r.ParseForm(); err != nil {
		return err
	}
	out, ok := obj.(*broker.OAuthTokenRequest)
	if !ok {
		return errors.New("unsupported target")
	}
	f := r.PostForm
	*out = broker.OAuthTokenRequest{
		GrantType: f.Get("grant_type"), Code: f.Get("code"), RedirectURI: f.Get("redirect_uri"), ClientID: f.Get("client_id"),
		CodeVerifier: f.Get("code_verifier"), RefreshToken: f.Get("refresh_token"), Resource: f.Get("resource"), Scope: f.Get("scope"),
	}
	return nil
}

// authorizeEntry validates the request and hands the browser to the
// console's consent page, which signs the user in first if needed.
func (h *HTTP) authorizeEntry(c *gin.Context) {
	var req broker.OAuthAuthorizeRequest
	if err := c.ShouldBindQuery(&req); err != nil {
		oauthFail(c, errAuthorizeRequest)
		return
	}
	_, fatal, redirectable := h.OAuth.Check(c.Request.Context(), req)
	switch {
	case fatal != nil:
		oauthFail(c, fatal)
	case redirectable != nil:
		c.Redirect(http.StatusFound, h.OAuth.ErrorRedirect(req, redirectable))
	default:
		c.Header("Cache-Control", "no-store")
		c.Redirect(http.StatusFound, strings.TrimRight(h.OAuthConsoleURL, "/")+"/ui/#/oauth?"+c.Request.URL.RawQuery)
	}
}

// consoleOnly admits only the console session cookie: consent must come
// from a person who signed in with both factors, never from an API token.
func consoleOnly(c *gin.Context) {
	if c.Request.Header.Get("Authorization") != "" {
		problem(c, http.StatusForbidden, "forbidden", "authorize clients from the console")
		return
	}
	c.Next()
}

// mountOAuthConsole adds the consent API and the user's authorizations.
func (h *HTTP) mountOAuthConsole(engine *gin.Engine, guards func(broker.AuthN, string) []gin.HandlerFunc) {
	consent := engine.Group("/oauth/consent", append([]gin.HandlerFunc{consoleOnly}, guards(h.Requester, planeRequest)...)...)
	consent.GET("", h.consentInfo)
	consent.POST("", limitBody(maxOAuthBody), h.consentDecision)
	sessions := engine.Group("/account/oauth", guards(h.Requester, planeRequest)...)
	sessions.GET("", h.oauthSessions)
	sessions.POST("/:id/revoke", limitBody(maxSmallJSONBody), h.revokeOAuthSession)
}

func (h *HTTP) consentInfo(c *gin.Context) {
	var req broker.OAuthAuthorizeRequest
	if err := c.ShouldBindQuery(&req); err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "malformed authorization request")
		return
	}
	consent, fatal, redirectable := h.OAuth.Check(c.Request.Context(), req)
	if fatal != nil {
		problem(c, http.StatusBadRequest, "invalid_request", fatal.Description)
		return
	}
	out := gin.H{"consent": consent}
	if redirectable != nil {
		out["error"] = redirectable
		out["redirectTo"] = h.OAuth.ErrorRedirect(req, redirectable)
	}
	writeJSON(c, http.StatusOK, out)
}

func (h *HTTP) consentDecision(c *gin.Context) {
	var body struct {
		Request broker.OAuthAuthorizeRequest `json:"request"`
		Approve bool                         `json:"approve"`
	}
	if err := c.ShouldBindWith(&body, strictJSON{}); err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "body does not match the consent contract")
		return
	}
	principal := c.MustGet(principalCtxKeyName).(broker.Principal)
	to, err := h.OAuth.Decide(c.Request.Context(), principal, body.Request, body.Approve)
	var e *broker.OAuthError
	switch {
	case errors.As(err, &e) && e.Status == http.StatusForbidden:
		problem(c, http.StatusForbidden, "forbidden", e.Description)
	case errors.As(err, &e) && e.Status < http.StatusInternalServerError:
		problem(c, http.StatusBadRequest, "invalid_request", e.Description)
	case err != nil:
		h.logger().Error("oauth consent failed", "error", err)
		problem(c, http.StatusServiceUnavailable, "audit_unavailable", "the authorization could not be recorded")
	default:
		writeJSON(c, http.StatusOK, gin.H{"redirectTo": to})
	}
}

func (h *HTTP) oauthSessions(c *gin.Context) {
	principal := c.MustGet(principalCtxKeyName).(broker.Principal)
	list, err := h.OAuth.Sessions(c.Request.Context(), principal.Subject)
	if err != nil {
		h.logger().Error("oauth sessions unavailable", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	writeJSON(c, http.StatusOK, gin.H{"sessions": list})
}

func (h *HTTP) revokeOAuthSession(c *gin.Context) {
	principal := c.MustGet(principalCtxKeyName).(broker.Principal)
	err := h.OAuth.RevokeSession(c.Request.Context(), principal.Subject, c.Param("id"))
	switch {
	case errors.Is(err, broker.ErrOAuthNotFound):
		problem(c, http.StatusNotFound, "not_found", "no such authorization")
	case err != nil:
		h.logger().Error("oauth revoke failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
	default:
		c.Status(http.StatusNoContent)
	}
}
