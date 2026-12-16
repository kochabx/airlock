package admin

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
)

func consoleOnly(c *gin.Context) {
	if c.Request.Header.Get(httpserver.HeaderAuthorization) != "" {
		httpserver.Problem(c, http.StatusForbidden, httpserver.CodeForbidden, "authorize clients from the console")
		return
	}
	c.Next()
}

func (h *Handler) mountOAuthConsole(engine *gin.Engine, guards func(broker.AuthN, string) []gin.HandlerFunc) {
	consent := engine.Group("/oauth/consent", append([]gin.HandlerFunc{consoleOnly}, guards(h.Requester, httpserver.PlaneRequest)...)...)
	consent.GET("", h.consentInfo)
	consent.POST("", httpserver.LimitBody(httpserver.MaxOAuthBody), h.consentDecision)
	sessions := engine.Group("/account/oauth", guards(h.Requester, httpserver.PlaneRequest)...)
	sessions.GET("", h.oauthSessions)
	sessions.POST("/:id/revoke", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.revokeOAuthSession)
}

func (h *Handler) consentInfo(c *gin.Context) {
	var req iam.OAuthAuthorizeRequest
	if err := c.ShouldBindQuery(&req); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "malformed authorization request")
		return
	}
	consent, fatal, redirectable := h.OAuth.Check(c.Request.Context(), req)
	if fatal != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, fatal.Description)
		return
	}
	out := gin.H{"consent": consent}
	if redirectable != nil {
		out["error"] = redirectable
		out["redirectTo"] = h.OAuth.ErrorRedirect(req, redirectable)
	}
	httpserver.WriteJSON(c, http.StatusOK, out)
}

func (h *Handler) consentDecision(c *gin.Context) {
	var body struct {
		Request iam.OAuthAuthorizeRequest `json:"request"`
		Approve bool                      `json:"approve"`
	}
	if err := c.ShouldBindWith(&body, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "body does not match the consent contract")
		return
	}
	principal := httpserver.Actor(c)
	to, err := h.OAuth.Decide(c.Request.Context(), principal, body.Request, body.Approve)
	e, isOAuthErr := errors.AsType[*iam.OAuthError](err)
	switch {
	case isOAuthErr && e.Status == http.StatusForbidden:
		httpserver.Problem(c, http.StatusForbidden, httpserver.CodeForbidden, e.Description)
	case isOAuthErr && e.Status < http.StatusInternalServerError:
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, e.Description)
	case err != nil:
		h.logger().Error("oauth consent failed", "error", err)
		httpserver.Problem(c, http.StatusServiceUnavailable, httpserver.CodeAuditUnavailable, "the authorization could not be recorded")
	default:
		httpserver.WriteJSON(c, http.StatusOK, gin.H{"redirectTo": to})
	}
}

func (h *Handler) oauthSessions(c *gin.Context) {
	principal := httpserver.Actor(c)
	list, err := h.OAuth.Sessions(c.Request.Context(), principal.Subject)
	if err != nil {
		h.logger().Error("oauth sessions unavailable", "error", err)
		httpserver.ProblemInternal(c)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{"sessions": list})
}

func (h *Handler) revokeOAuthSession(c *gin.Context) {
	principal := httpserver.Actor(c)
	err := h.OAuth.RevokeSession(c.Request.Context(), principal.Subject, c.Param("id"))
	switch {
	case errors.Is(err, iam.ErrOAuthNotFound):
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "no such authorization")
	case err != nil:
		h.logger().Error("oauth revoke failed", "error", err)
		httpserver.ProblemInternal(c)
	default:
		c.Status(http.StatusNoContent)
	}
}
