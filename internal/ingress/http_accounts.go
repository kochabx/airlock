package ingress

import (
	"errors"
	"net/http"
	"slices"
	"time"
	"uuid"

	"airlock/internal/broker"
	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

// UserOptions are the values the console offers when an administrator
// assigns roles, environments and namespaces: everything the configuration
// mentions, so assignments match what exports and policies check.
type UserOptions struct {
	Roles        []string `json:"roles"`
	Environments []string `json:"environments"`
	Namespaces   []string `json:"namespaces"`
}

// UserRequest creates (with username) or updates a user.
type UserRequest struct {
	Username     string             `json:"username" binding:"max=128"`
	Kind         broker.AccountKind `json:"kind" binding:"omitempty,oneof=user service"`
	Roles        []string           `json:"roles" binding:"max=64,dive,required,max=128"`
	Tenant       string             `json:"tenant" binding:"max=128"`
	Environments []string           `json:"environments" binding:"max=64,dive,required,max=128"`
	Namespaces   []string           `json:"namespaces" binding:"max=64,dive,required,max=128"`
	CertCNs      []string           `json:"certCns" binding:"max=64,dive,required,max=128"`
	LarkOpenID   string             `json:"larkOpenId" binding:"max=128"`
	Disabled     bool               `json:"disabled"`
}

func (r UserRequest) profile() broker.AccountProfile {
	return broker.AccountProfile{Roles: r.Roles, Tenant: r.Tenant, Environments: r.Environments,
		Namespaces: r.Namespaces, CertCNs: r.CertCNs, LarkOpenID: r.LarkOpenID}
}

// TokenCreateRequest issues an API token; ttlDays 0 never expires.
type TokenCreateRequest struct {
	Name    string `json:"name" binding:"required,max=64"`
	TTLDays int    `json:"ttlDays" binding:"min=0,max=366"`
}

// UserURI names a user in a path.
type UserURI struct {
	Name string `uri:"name" binding:"required,max=128"`
}

// TokenURI names an API token in a path.
type TokenURI struct {
	ID string `uri:"id" binding:"required,uuid"`
}

// mountAccounts adds self-service (/account: profile and own API tokens,
// any signed-in user) and user administration (/admin/users and
// /admin/tokens, the admin role).
func (h HTTP) mountAccounts(engine *gin.Engine, guards func(broker.AuthN, string, rate.Limit) []gin.HandlerFunc) {
	if h.Accounts == nil {
		return
	}
	if h.Requester != nil {
		self := engine.Group("/account", guards(h.Requester, planeRequest, or(h.ReviewRate, defaultReviewRate))...)
		self.GET("", h.profile)
		self.GET("/tokens", h.listTokens(false))
		self.POST("/tokens", limitBody(maxSmallJSONBody), h.issueToken)
		self.POST("/tokens/:id/revoke", h.revokeToken(false))
		self.DELETE("/tokens/:id", h.deleteToken(false))
	}
	if h.AdminAuth != nil {
		users := engine.Group("/admin/users", guards(h.AdminAuth, planeAdmin, or(h.AdminRate, defaultAdminRate))...)
		users.GET("", h.listUsers)
		users.GET("/options", h.userOptions)
		users.POST("", limitBody(16<<10), h.createUser)
		users.PUT("/:name", limitBody(16<<10), h.updateUser)
		users.DELETE("/:name", h.deleteUser)
		users.POST("/:name/tokens", limitBody(maxSmallJSONBody), h.issueServiceToken)
		users.POST("/:name/reset-password", h.resetPassword)
		users.POST("/:name/reset-totp", h.resetTOTP)
		tokens := engine.Group("/admin/tokens", guards(h.AdminAuth, planeAdmin, or(h.AdminRate, defaultAdminRate))...)
		tokens.GET("", h.listTokens(true))
		tokens.POST("/:id/revoke", h.revokeToken(true))
		tokens.DELETE("/:id", h.deleteToken(true))
	}
}

func actor(c *gin.Context) broker.Principal { return c.MustGet(principalCtxKeyName).(broker.Principal) }

// accountAudit records an account change before it is applied; failing to
// record it refuses the change.
func (h HTTP) accountAudit(c *gin.Context, action, target string) bool {
	event := broker.AuditEvent{
		Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: actor(c).Subject, Agent: "console",
		Tool: action, Decision: string(broker.DecisionAllow), Reason: target, Result: "account_intent",
	}
	if err := h.Audit.Write(c.Request.Context(), event); err != nil {
		problem(c, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
		return false
	}
	return true
}

func (h HTTP) accountProblem(c *gin.Context, err error) {
	switch {
	case errors.Is(err, broker.ErrAccountNotFound):
		problem(c, http.StatusNotFound, "not_found", "not found")
	case errors.Is(err, broker.ErrAccountExists):
		problem(c, http.StatusConflict, "conflict", "a user with this name exists")
	case errors.Is(err, broker.ErrAccountValueInUse):
		problem(c, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, broker.ErrAccountInvalid):
		problem(c, http.StatusBadRequest, "invalid_request", err.Error())
	default:
		h.logger().Error("account operation failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
	}
}

func (h HTTP) profile(c *gin.Context) {
	u, err := h.Accounts.Get(c.Request.Context(), actor(c).Subject)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	c.JSON(http.StatusOK, u)
}

func (h HTTP) listTokens(all bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		owner := actor(c).Subject
		if all {
			owner = ""
		}
		tokens, err := h.Accounts.Tokens(c.Request.Context(), owner)
		if err != nil {
			h.accountProblem(c, err)
			return
		}
		c.JSON(http.StatusOK, gin.H{"tokens": tokens})
	}
}

// issueToken creates an API token for the caller; the secret is in this
// response only.
func (h HTTP) issueToken(c *gin.Context) {
	h.issueAccountToken(c, actor(c).Subject)
}

func (h HTTP) issueServiceToken(c *gin.Context) {
	var uri UserURI
	if err := c.ShouldBindUri(&uri); err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "invalid account name")
		return
	}
	u, err := h.Accounts.Get(c.Request.Context(), uri.Name)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	if u.Kind != broker.AccountKindService {
		h.accountProblem(c, broker.ErrAccountInvalid)
		return
	}
	h.issueAccountToken(c, u.Username)
}

func (h HTTP) issueAccountToken(c *gin.Context, owner string) {
	var body TokenCreateRequest
	if err := c.ShouldBindWith(&body, strictJSON{}); err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "request body does not match the token contract")
		return
	}
	if !h.accountAudit(c, "token_issue", owner+"/"+body.Name) {
		return
	}
	t, secret, err := h.Accounts.IssueToken(c.Request.Context(), owner, body.Name,
		time.Duration(body.TTLDays)*24*time.Hour)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"token": t, "secret": secret})
}

func (h HTTP) revokeToken(everyone bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		var uri TokenURI
		if err := c.ShouldBindUri(&uri); err != nil {
			problem(c, http.StatusNotFound, "not_found", "token not found")
			return
		}
		owner := actor(c).Subject
		if everyone {
			owner = ""
		}
		if !h.accountAudit(c, "token_revoke", uri.ID) {
			return
		}
		t, err := h.Accounts.RevokeToken(c.Request.Context(), uri.ID, owner)
		if err != nil {
			h.accountProblem(c, err)
			return
		}
		c.JSON(http.StatusOK, t)
	}
}

func (h HTTP) deleteToken(everyone bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		var uri TokenURI
		if err := c.ShouldBindUri(&uri); err != nil {
			problem(c, http.StatusNotFound, "not_found", "token not found")
			return
		}
		owner := actor(c).Subject
		if everyone {
			owner = ""
		}
		if !h.accountAudit(c, "token_delete", uri.ID) {
			return
		}
		if err := h.Accounts.DeleteToken(c.Request.Context(), uri.ID, owner); err != nil {
			h.accountProblem(c, err)
			return
		}
		c.Status(http.StatusNoContent)
	}
}

func (h HTTP) deleteUser(c *gin.Context) {
	var uri UserURI
	if err := c.ShouldBindUri(&uri); err != nil {
		problem(c, http.StatusNotFound, "not_found", "account not found")
		return
	}
	if actor(c).Subject == uri.Name {
		problem(c, http.StatusConflict, "self_delete", "cannot delete your own account")
		return
	}
	if !h.accountAudit(c, "account_delete", uri.Name) {
		return
	}
	if err := h.Accounts.Delete(c.Request.Context(), uri.Name); err != nil {
		h.accountProblem(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h HTTP) listUsers(c *gin.Context) {
	users, err := h.Accounts.List(c.Request.Context())
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": users})
}

func (h HTTP) userOptions(c *gin.Context) {
	opts := UserOptions{Roles: []string{}, Environments: []string{}, Namespaces: []string{}}
	if h.UserOptions != nil {
		opts = h.UserOptions()
	}
	c.JSON(http.StatusOK, opts)
}

func bindUser(c *gin.Context) (UserRequest, bool) {
	var body UserRequest
	if err := c.ShouldBindWith(&body, strictJSON{}); err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "request body does not match the user contract")
		return body, false
	}
	return body, true
}

// createUser adds a local user; the temporary password is in this response
// only, and the user must change it and enroll TOTP at first login.
func (h HTTP) createUser(c *gin.Context) {
	body, ok := bindUser(c)
	if !ok {
		return
	}
	if !broker.ValidUsername(body.Username) {
		problem(c, http.StatusBadRequest, "invalid_request", "username: letters, digits and . _ @ - (up to 128)")
		return
	}
	if !h.accountAudit(c, "user_create", body.Username) {
		return
	}
	if body.Kind == broker.AccountKindService {
		u, err := h.Accounts.CreateService(c.Request.Context(), body.Username, body.profile(), body.Disabled)
		if err != nil {
			h.accountProblem(c, err)
			return
		}
		c.JSON(http.StatusCreated, gin.H{"user": u})
		return
	}
	u, temp, err := h.Accounts.Create(c.Request.Context(), body.Username, body.profile())
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	if body.Disabled {
		u, err = h.Accounts.Update(c.Request.Context(), u.Username, u.AccountProfile, true)
		if err != nil {
			h.accountProblem(c, err)
			return
		}
	}
	c.JSON(http.StatusCreated, gin.H{"user": u, "password": temp})
}

// updateUser replaces a user's grants. Administrators cannot disable
// themselves or drop their own admin role, so the last one cannot lock
// everyone out by accident.
func (h HTTP) updateUser(c *gin.Context) {
	var uri UserURI
	if err := c.ShouldBindUri(&uri); err != nil {
		problem(c, http.StatusNotFound, "not_found", "user not found")
		return
	}
	body, ok := bindUser(c)
	if !ok {
		return
	}
	if body.Username != "" && body.Username != uri.Name {
		problem(c, http.StatusBadRequest, "invalid_request", "users cannot be renamed")
		return
	}
	if uri.Name == actor(c).Subject && (body.Disabled || !slices.Contains(body.Roles, broker.RoleAdmin)) {
		problem(c, http.StatusConflict, "conflict", "you cannot disable yourself or remove your own admin role")
		return
	}
	if !h.accountAudit(c, "user_update", uri.Name) {
		return
	}
	if body.Kind != "" {
		u, err := h.Accounts.Get(c.Request.Context(), uri.Name)
		if err != nil {
			h.accountProblem(c, err)
			return
		}
		if u.Kind != body.Kind {
			h.accountProblem(c, broker.ErrAccountInvalid)
			return
		}
	}
	u, err := h.Accounts.Update(c.Request.Context(), uri.Name, body.profile(), body.Disabled)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	c.JSON(http.StatusOK, u)
}

func (h HTTP) resetPassword(c *gin.Context) {
	var uri UserURI
	if err := c.ShouldBindUri(&uri); err != nil {
		problem(c, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if !h.accountAudit(c, "user_reset_password", uri.Name) {
		return
	}
	temp, err := h.Accounts.ResetPassword(c.Request.Context(), uri.Name)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"password": temp})
}

func (h HTTP) resetTOTP(c *gin.Context) {
	var uri UserURI
	if err := c.ShouldBindUri(&uri); err != nil {
		problem(c, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if !h.accountAudit(c, "user_reset_totp", uri.Name) {
		return
	}
	if err := h.Accounts.ResetTOTP(c.Request.Context(), uri.Name); err != nil {
		h.accountProblem(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
