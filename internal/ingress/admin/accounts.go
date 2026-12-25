package admin

import (
	"errors"
	"fmt"
	"net/http"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
)

// TokenCreateRequest issues an API token; ttlDays 0 never expires.
type TokenCreateRequest struct {
	Name    string `json:"name" binding:"required,max=64"`
	TTLDays int    `json:"ttlDays" binding:"min=0,max=366"`
}

// TokenURI names an API token in a path.
type TokenURI struct {
	ID string `uri:"id" binding:"required,uuid"`
}

func (h *Handler) mountAccounts(engine *gin.Engine, guards func(broker.AuthN, string) []gin.HandlerFunc) {
	if h.Directory == nil {
		return
	}
	if h.Requester != nil {
		self := engine.Group("/account", guards(h.Requester, httpserver.PlaneRequest)...)
		self.GET("", h.profile)
		self.GET("/tokens", h.listTokens(false))
		self.POST("/tokens", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.issueToken)
		self.POST("/tokens/:id/revoke", h.revokeToken(false))
		self.DELETE("/tokens/:id", h.deleteToken(false))
	}
	if h.AdminAuth != nil {
		users := engine.Group("/admin/users", guards(h.AdminAuth, httpserver.PlaneAdmin)...)
		users.GET("", h.listUsers)
		users.GET("/options", h.userOptions)
		users.POST("", httpserver.LimitBody(16<<10), h.createUser)
		users.PUT("/:name", httpserver.LimitBody(16<<10), h.updateUser)
		users.DELETE("/:name", h.deleteUser)
		users.POST("/:name/tokens", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.issueServiceToken)
		users.POST("/:name/reset-password", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.resetPassword)
		users.POST("/:name/reset-totp", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.resetTOTP)
		tokens := engine.Group("/admin/tokens", guards(h.AdminAuth, httpserver.PlaneAdmin)...)
		tokens.GET("", h.listTokens(true))
		tokens.POST("/:id/revoke", h.revokeToken(true))
		tokens.DELETE("/:id", h.deleteToken(true))
	}
}

func (h *Handler) accountAudit(c *gin.Context, action, target string) bool {
	event := broker.AuditEvent{
		Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: httpserver.Actor(c).Subject, Agent: broker.AgentConsole,
		Tool: action, Decision: broker.DecisionAllow, Reason: target, Result: "account_intent",
	}
	if err := h.writeAudit(c.Request.Context(), event); err != nil {
		httpserver.ProblemAuditUnavailable(c)
		return false
	}
	return true
}

func (h *Handler) accountProblem(c *gin.Context, err error) {
	switch {
	case errors.Is(err, iam.ErrAccountNotFound):
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "not found")
	case errors.Is(err, iam.ErrAccountExists):
		httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict, "a user with this name exists")
	case errors.Is(err, iam.ErrAccountValueInUse), errors.Is(err, iam.ErrLastAdmin):
		httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict, err.Error())
	case errors.Is(err, iam.ErrAccountInvalid):
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
	default:
		h.logger().Error("account operation failed", "error", err)
		httpserver.ProblemInternal(c)
	}
}

func (h *Handler) profile(c *gin.Context) {
	u, err := h.Directory.Get(c.Request.Context(), httpserver.Actor(c).Subject)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, u)
}

func (h *Handler) listTokens(all bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		owner := httpserver.Actor(c).Subject
		if all {
			owner = ""
		}
		tokens, err := h.APITokens.Tokens(c.Request.Context(), owner)
		if err != nil {
			h.accountProblem(c, err)
			return
		}
		httpserver.WriteJSON(c, http.StatusOK, gin.H{"tokens": tokens})
	}
}

func (h *Handler) issueServiceToken(c *gin.Context) {
	var uri UserURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid account name")
		return
	}
	u, err := h.Directory.Get(c.Request.Context(), uri.Name)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	if u.Kind != broker.AccountKindService {
		h.accountProblem(c, iam.ErrAccountInvalid)
		return
	}
	h.issueAccountToken(c, u.Username, true)
}

func (h *Handler) issueToken(c *gin.Context) {
	h.issueAccountToken(c, httpserver.Actor(c).Subject, false)
}

func (h *Handler) issueAccountToken(c *gin.Context, owner string, requireSign bool) {
	var body TokenCreateRequest
	if err := c.ShouldBindWith(&body, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "request body does not match the token contract")
		return
	}
	if requireSign {
		summary := fmt.Sprintf("issue service token %q for %s (ttlDays=%d)", body.Name, owner, body.TTLDays)
		if !h.requireChangeSign(c, "iam", "service.token.issue", owner, body, summary) {
			return
		}
	}
	if !h.accountAudit(c, "token_issue", owner+"/"+body.Name) {
		return
	}
	t, secret, err := h.APITokens.IssueToken(c.Request.Context(), owner, body.Name,
		time.Duration(body.TTLDays)*24*time.Hour)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusCreated, gin.H{"token": t, "secret": secret})
}

func (h *Handler) revokeToken(everyone bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		var uri TokenURI
		if err := c.ShouldBindUri(&uri); err != nil {
			httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "token not found")
			return
		}
		owner := httpserver.Actor(c).Subject
		if everyone {
			owner = ""
		}
		if !h.accountAudit(c, "token_revoke", uri.ID) {
			return
		}
		t, err := h.APITokens.RevokeToken(c.Request.Context(), uri.ID, owner)
		if err != nil {
			h.accountProblem(c, err)
			return
		}
		httpserver.WriteJSON(c, http.StatusOK, t)
	}
}

func (h *Handler) deleteToken(everyone bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		var uri TokenURI
		if err := c.ShouldBindUri(&uri); err != nil {
			httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "token not found")
			return
		}
		owner := httpserver.Actor(c).Subject
		if everyone {
			owner = ""
		}
		if !h.accountAudit(c, "token_delete", uri.ID) {
			return
		}
		if err := h.APITokens.DeleteToken(c.Request.Context(), uri.ID, owner); err != nil {
			h.accountProblem(c, err)
			return
		}
		c.Status(http.StatusNoContent)
	}
}
