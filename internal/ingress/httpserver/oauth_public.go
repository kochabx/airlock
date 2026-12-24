package httpserver

import (
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"golang.org/x/time/rate"
)

var (
	errFormBody = &iam.OAuthError{
		Code: iam.OAuthErrInvalidRequest, Description: "body must be application/x-www-form-urlencoded", Status: http.StatusBadRequest,
	}
	errClientMetadata = &iam.OAuthError{
		Code: "invalid_client_metadata", Description: "body must be JSON client metadata", Status: http.StatusBadRequest,
	}
	errAuthorizeRequest = &iam.OAuthError{
		Code: "invalid_request", Description: "malformed authorization request", Status: http.StatusBadRequest,
	}
)

const (
	wellKnownAuthServer = "/.well-known/oauth-authorization-server"
	MaxOAuthBody        = 16 << 10
)

type oauthLimits struct {
	once                          sync.Once
	register, exchange, authorize Buckets
}

func (l *oauthLimits) init() {
	l.once.Do(func() {
		l.register.Every, l.register.Burst = rate.Limit(20.0/3600), 5
		l.exchange.Every, l.exchange.Burst = rate.Limit(1), 20
		l.authorize.Every, l.authorize.Burst = rate.Limit(1), 30
	})
}

func (s *Server) limitOAuth(limits *oauthLimits, b func(*oauthLimits) *Buckets, key string) gin.HandlerFunc {
	return func(c *gin.Context) {
		limits.init()
		var ok bool
		if s.Shared.SharedLimits != nil {
			bk := b(limits)
			bucketKey := "oauth:" + key + ":" + c.ClientIP()
			n, err := broker.IncrWindow(c.Request.Context(), s.Shared.SharedLimits, bucketKey, SharedWindow(bk.Every, bk.Burst))
			ok = err == nil && n <= int64(bk.Burst)
		} else {
			ok = b(limits).Allow(key + ":" + c.ClientIP())
		}
		if !ok {
			oauthFail(c, &iam.OAuthError{Code: "slow_down", Description: "too many requests", Status: http.StatusTooManyRequests})
			return
		}
		c.Next()
	}
}

func oauthFail(c *gin.Context, err error) {
	e, ok := errors.AsType[*iam.OAuthError](err)
	if !ok {
		e = &iam.OAuthError{Code: iam.OAuthErrServerError, Description: "the authorization server failed", Status: http.StatusInternalServerError}
	}
	c.Header("Cache-Control", "no-store")
	AbortJSON(c, e.Status, e)
}

func (s *Server) mountOAuthPublic(engine *gin.Engine) {
	o := s.Data.OAuth
	limits := &oauthLimits{}
	engine.GET(wellKnownAuthServer, func(c *gin.Context) {
		c.Header("Cache-Control", "public, max-age=3600")
		WriteJSON(c, http.StatusOK, o.Metadata())
	})
	engine.POST("/oauth/register", s.limitOAuth(limits, func(l *oauthLimits) *Buckets { return &l.register }, "register"),
		LimitBody(MaxOAuthBody), func(c *gin.Context) {
			raw, err := io.ReadAll(c.Request.Body)
			var req iam.OAuthRegisterRequest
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
			WriteJSON(c, http.StatusCreated, res)
		})
	engine.GET("/oauth/authorize", s.limitOAuth(limits, func(l *oauthLimits) *Buckets { return &l.authorize }, "authorize"),
		s.authorizeEntry)
	engine.POST("/oauth/token", s.limitOAuth(limits, func(l *oauthLimits) *Buckets { return &l.exchange }, "token"),
		LimitBody(MaxOAuthBody), func(c *gin.Context) {
			var req iam.OAuthTokenRequest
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
			WriteJSON(c, http.StatusOK, res)
		})
	engine.POST("/oauth/revoke", s.limitOAuth(limits, func(l *oauthLimits) *Buckets { return &l.exchange }, "revoke"),
		LimitBody(MaxOAuthBody), func(c *gin.Context) {
			c.Header("Cache-Control", "no-store")
			c.Header("Pragma", "no-cache")
			mediaType, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
			if err != nil || mediaType != contentTypeForm || c.Request.ParseForm() != nil {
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

type formBinding struct{}

func (formBinding) Name() string { return "oauth-form" }

func (formBinding) Bind(r *http.Request, obj any) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != contentTypeForm {
		return errors.New("form body required")
	}
	if err := r.ParseForm(); err != nil {
		return err
	}
	out, ok := obj.(*iam.OAuthTokenRequest)
	if !ok {
		return errors.New("unsupported target")
	}
	f := r.PostForm
	*out = iam.OAuthTokenRequest{
		GrantType: f.Get("grant_type"), Code: f.Get("code"), RedirectURI: f.Get("redirect_uri"), ClientID: f.Get("client_id"),
		CodeVerifier: f.Get("code_verifier"), RefreshToken: f.Get("refresh_token"), Resource: f.Get("resource"), Scope: f.Get("scope"),
	}
	return nil
}

func (s *Server) authorizeEntry(c *gin.Context) {
	var req iam.OAuthAuthorizeRequest
	if err := c.ShouldBindQuery(&req); err != nil {
		oauthFail(c, errAuthorizeRequest)
		return
	}
	_, fatal, redirectable := s.Data.OAuth.Check(c.Request.Context(), req)
	switch {
	case fatal != nil:
		oauthFail(c, fatal)
	case redirectable != nil:
		c.Redirect(http.StatusFound, s.Data.OAuth.ErrorRedirect(req, redirectable))
	default:
		c.Header("Cache-Control", "no-store")
		c.Redirect(http.StatusFound, strings.TrimRight(s.Data.OAuthConsoleURL, "/")+"/ui/#/oauth?"+c.Request.URL.RawQuery)
	}
}
