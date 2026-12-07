package ingress

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"uuid"

	"airlock/internal/broker"
	"github.com/gin-gonic/gin"
)

// UserOptions are the values the console offers when an administrator
// assigns roles, environments and namespaces: everything the configuration
// mentions, so assignments match what exports and policies check.
type UserOptions struct {
	Roles []string `json:"roles"`
	// StaffRoles are the management roles a service account cannot hold.
	StaffRoles   []string `json:"staffRoles"`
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
	LarkOpenID   string             `json:"larkOpenId" binding:"max=128"`
	Disabled     bool               `json:"disabled"`
}

func (r UserRequest) profile() broker.AccountProfile {
	return broker.AccountProfile{Roles: r.Roles, Tenant: r.Tenant, Environments: r.Environments,
		Namespaces: r.Namespaces, LarkOpenID: r.LarkOpenID}
}

// SelfProfileRequest updates the caller's own mutable profile fields.
type SelfProfileRequest struct {
	LarkOpenID string `json:"larkOpenId" binding:"max=128"`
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
func (h HTTP) mountAccounts(engine *gin.Engine, guards func(broker.AuthN, string) []gin.HandlerFunc) {
	if h.Directory == nil {
		return
	}
	if h.Requester != nil {
		self := engine.Group("/account", guards(h.Requester, planeRequest)...)
		self.GET("", h.profile)
		self.PUT("", limitBody(maxSmallJSONBody), h.updateProfile)
		self.GET("/tokens", h.listTokens(false))
		self.POST("/tokens", limitBody(maxSmallJSONBody), h.issueToken)
		self.POST("/tokens/:id/revoke", h.revokeToken(false))
		self.DELETE("/tokens/:id", h.deleteToken(false))
	}
	if h.AdminAuth != nil {
		users := engine.Group("/admin/users", guards(h.AdminAuth, planeAdmin)...)
		users.GET("", h.listUsers)
		users.GET("/options", h.userOptions)
		users.POST("", limitBody(16<<10), h.createUser)
		users.PUT("/:name", limitBody(16<<10), h.updateUser)
		users.DELETE("/:name", h.deleteUser)
		users.POST("/:name/tokens", limitBody(maxSmallJSONBody), h.issueServiceToken)
		users.POST("/:name/reset-password", limitBody(maxSmallJSONBody), h.resetPassword)
		users.POST("/:name/reset-totp", limitBody(maxSmallJSONBody), h.resetTOTP)
		tokens := engine.Group("/admin/tokens", guards(h.AdminAuth, planeAdmin)...)
		tokens.GET("", h.listTokens(true))
		tokens.POST("/:id/revoke", h.revokeToken(true))
		tokens.DELETE("/:id", h.deleteToken(true))
	}
}

func actor(c *gin.Context) broker.Principal { return c.MustGet(principalCtxKeyName).(broker.Principal) }

func sameSet(a, b []string, wildcard bool) bool {
	norm := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, v := range in {
			if wildcard && v == "*" {
				continue
			}
			out = append(out, v)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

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
	case errors.Is(err, broker.ErrAccountValueInUse), errors.Is(err, broker.ErrLastAdmin):
		problem(c, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, broker.ErrAccountInvalid):
		problem(c, http.StatusBadRequest, "invalid_request", err.Error())
	default:
		h.logger().Error("account operation failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
	}
}

func (h HTTP) profile(c *gin.Context) {
	u, err := h.Directory.Get(c.Request.Context(), actor(c).Subject)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	c.JSON(http.StatusOK, u)
}

func (h HTTP) updateProfile(c *gin.Context) {
	var body SelfProfileRequest
	if err := c.ShouldBindWith(&body, strictJSON{}); err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "request body does not match the profile contract")
		return
	}
	name := actor(c).Subject
	if !h.accountAudit(c, "account_profile", name) {
		return
	}
	u, err := h.Directory.Get(c.Request.Context(), name)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	p := u.AccountProfile
	p.LarkOpenID = strings.TrimSpace(body.LarkOpenID)
	updated, err := h.Directory.Update(c.Request.Context(), name, p, u.Disabled)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	c.JSON(http.StatusOK, updated)
}

func (h HTTP) listTokens(all bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		owner := actor(c).Subject
		if all {
			owner = ""
		}
		tokens, err := h.APITokens.Tokens(c.Request.Context(), owner)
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
	u, err := h.Directory.Get(c.Request.Context(), uri.Name)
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
	t, secret, err := h.APITokens.IssueToken(c.Request.Context(), owner, body.Name,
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
		t, err := h.APITokens.RevokeToken(c.Request.Context(), uri.ID, owner)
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
		if err := h.APITokens.DeleteToken(c.Request.Context(), uri.ID, owner); err != nil {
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
	if err := h.Directory.Delete(c.Request.Context(), uri.Name); err != nil {
		h.accountProblem(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h HTTP) listUsers(c *gin.Context) {
	users, err := h.Directory.List(c.Request.Context())
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": users})
}

func (h HTTP) userOptions(c *gin.Context) {
	opts := UserOptions{Roles: []string{}, StaffRoles: broker.StaffRoles, Environments: []string{}, Namespaces: []string{}}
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
		u, err := h.Directory.CreateService(c.Request.Context(), body.Username, body.profile(), body.Disabled)
		if err != nil {
			h.accountProblem(c, err)
			return
		}
		c.JSON(http.StatusCreated, gin.H{"user": u})
		return
	}
	u, temp, err := h.Directory.Create(c.Request.Context(), body.Username, body.profile())
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	if body.Disabled {
		u, err = h.Directory.Update(c.Request.Context(), u.Username, u.AccountProfile, true)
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
	isSelf := uri.Name == actor(c).Subject
	var existing broker.Account
	if isSelf || body.Kind != "" {
		u, err := h.Directory.Get(c.Request.Context(), uri.Name)
		if err != nil {
			h.accountProblem(c, err)
			return
		}
		existing = u
		if body.Kind != "" && existing.Kind != body.Kind {
			h.accountProblem(c, broker.ErrAccountInvalid)
			return
		}
	}
	if isSelf && (body.Disabled ||
		!sameSet(existing.Roles, body.Roles, false) ||
		!sameSet(existing.Environments, body.Environments, true) ||
		!sameSet(existing.Namespaces, body.Namespaces, true)) {
		problem(c, http.StatusConflict, "conflict", "you cannot modify your own roles, scope, or disabled state")
		return
	}
	if !h.accountAudit(c, "user_update", uri.Name) {
		return
	}
	u, err := h.Directory.Update(c.Request.Context(), uri.Name, body.profile(), body.Disabled)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	c.JSON(http.StatusOK, u)
}

func (h HTTP) resetPassword(c *gin.Context) {
	name, ok := h.confirmReset(c, "user_reset_password")
	if !ok {
		return
	}
	temp, err := h.Directory.ResetPassword(c.Request.Context(), name)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"password": temp})
}

func (h HTTP) resetTOTP(c *gin.Context) {
	name, ok := h.confirmReset(c, "user_reset_totp")
	if !ok {
		return
	}
	if err := h.Security.ResetTOTP(c.Request.Context(), name); err != nil {
		h.accountProblem(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// confirmReset guards a password or TOTP reset, which hands control of an
// account to whoever holds the result: the target must be someone else
// (administrators change their own password with the current one, and
// recover a lost TOTP with the CLI), and the administrator proves their own
// TOTP, so a stolen session cookie or API token cannot take over approvers.
// The intent is audited first; a rejected code is audited as denied.
func (h HTTP) confirmReset(c *gin.Context, action string) (string, bool) {
	var uri UserURI
	if err := c.ShouldBindUri(&uri); err != nil {
		problem(c, http.StatusNotFound, "not_found", "user not found")
		return "", false
	}
	self := actor(c)
	if uri.Name == self.Subject {
		problem(c, http.StatusConflict, "conflict",
			"you cannot reset your own account: change your password in your account settings, or recover a lost TOTP with the airlock CLI")
		return "", false
	}
	var body ResetRequest
	if err := c.ShouldBindWith(&body, strictJSON{}); err != nil {
		problemTOTPInvalid(c, http.StatusForbidden)
		return "", false
	}
	if !h.accountAudit(c, action, uri.Name) {
		return "", false
	}
	err := broker.ErrTOTPInvalid
	if h.TOTP != nil {
		err = h.TOTP.Verify(c.Request.Context(), self.Subject, body.TOTP)
	}
	if err != nil {
		event := broker.AuditEvent{
			Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: self.Subject, Agent: "console",
			Tool: action, Decision: string(broker.DecisionDeny), Reason: uri.Name, Result: "totp_rejected",
		}
		_ = h.Audit.Write(c.Request.Context(), event)
		problemTOTPInvalid(c, http.StatusForbidden)
		return "", false
	}
	return uri.Name, true
}
