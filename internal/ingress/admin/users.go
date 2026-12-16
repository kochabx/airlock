package admin

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
)

// UserOptions are the values the console offers when an administrator
// assigns roles, environments and namespaces.
type UserOptions struct {
	Roles        []string            `json:"roles"`
	SystemRoles   []string            `json:"systemRoles"`
	Environments []string            `json:"environments"`
	Scopes       map[string][]string `json:"scopes"`
	RoleScopes   map[string][]string `json:"roleScopes"`
}

// UserRequest creates (with username) or updates a user.
type UserRequest struct {
	SystemRoles   []string            `json:"systemRoles" binding:"max=4,dive,required,max=16"`
	Username     string              `json:"username" binding:"max=128"`
	Kind         broker.AccountKind  `json:"kind" binding:"omitempty,oneof=user service"`
	Roles        []string            `json:"roles" binding:"max=64,dive,required,max=128"`
	Tenant       string              `json:"tenant" binding:"max=128"`
	Environments []string            `json:"environments" binding:"max=64,dive,required,max=128"`
	Scopes       map[string][]string `json:"scopes" binding:"max=32,dive,keys,required,max=64,endkeys,max=64,dive,required,max=128"`
	LarkOpenID   string              `json:"larkOpenId" binding:"max=128"`
	Disabled     bool                `json:"disabled"`
}

func (r UserRequest) profile() iam.AccountProfile {
	return iam.AccountProfile{SystemRoles: r.SystemRoles, Roles: r.Roles, Tenant: r.Tenant, Environments: r.Environments,
		Scopes: r.Scopes, LarkOpenID: r.LarkOpenID}
}

// UserURI names a user in a path.
type UserURI struct {
	Name string `uri:"name" binding:"required,max=128"`
}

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

func (h *Handler) deleteUser(c *gin.Context) {
	var uri UserURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "account not found")
		return
	}
	if httpserver.Actor(c).Subject == uri.Name {
		httpserver.Problem(c, http.StatusConflict, "self_delete", "cannot delete your own account")
		return
	}
	if !h.requireIAMSign(c, "user.delete", uri.Name, nil, "delete account "+uri.Name) {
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

func (h *Handler) listUsers(c *gin.Context) {
	users, err := h.Directory.List(c.Request.Context())
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{"users": users})
}

func (h *Handler) userOptions(c *gin.Context) {
	opts := UserOptions{Roles: []string{}, SystemRoles: iam.SystemRoles, Environments: []string{}, Scopes: map[string][]string{}, RoleScopes: map[string][]string{}}
	if h.UserOptions != nil {
		var err error
		opts, err = h.UserOptions(c.Request.Context())
		if err != nil {
			h.accountProblem(c, err)
			return
		}
	}
	httpserver.WriteJSON(c, http.StatusOK, opts)
}

func bindUser(c *gin.Context) (UserRequest, bool) {
	var body UserRequest
	if err := c.ShouldBindWith(&body, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "request body does not match the user contract")
		return body, false
	}
	return body, true
}

func (h *Handler) createUser(c *gin.Context) {
	body, ok := bindUser(c)
	if !ok {
		return
	}
	if !iam.ValidUsername(body.Username) {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "username: letters, digits and . _ @ - (up to 128)")
		return
	}
	kind := string(body.Kind)
	if kind == "" {
		kind = string(broker.AccountKindUser)
	}
	summary := fmt.Sprintf("create %s %s (system=%s, roles=%s, envs=%s)",
		kind, body.Username, strings.Join(body.SystemRoles, ","), strings.Join(body.Roles, ","), strings.Join(body.Environments, ","))
	if !h.requireIAMSign(c, "user.create", body.Username, body, summary) {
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
		httpserver.WriteJSON(c, http.StatusCreated, gin.H{"user": u})
		return
	}
	u, temp, err := h.Directory.CreateUser(c.Request.Context(), body.Username, body.profile(), body.Disabled)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusCreated, gin.H{"user": u, "password": temp})
}

func (h *Handler) updateUser(c *gin.Context) {
	var uri UserURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "user not found")
		return
	}
	body, ok := bindUser(c)
	if !ok {
		return
	}
	if body.Username != "" && body.Username != uri.Name {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "users cannot be renamed")
		return
	}
	isSelf := uri.Name == httpserver.Actor(c).Subject
	var existing iam.Account
	if isSelf || body.Kind != "" {
		u, err := h.Directory.Get(c.Request.Context(), uri.Name)
		if err != nil {
			h.accountProblem(c, err)
			return
		}
		existing = u
		if body.Kind != "" && existing.Kind != body.Kind {
			h.accountProblem(c, iam.ErrAccountInvalid)
			return
		}
	}
	if isSelf && (body.Disabled ||
		!sameSet(existing.SystemRoles, body.SystemRoles, false) ||
		!sameSet(existing.Roles, body.Roles, false) ||
		!sameSet(existing.Environments, body.Environments, true) ||
		!sameScopeMap(existing.Scopes, body.Scopes)) {
		httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict, "you cannot modify your own roles, scope, or disabled state")
		return
	}
	summary := fmt.Sprintf("update %s (system=%s, roles=%s, envs=%s, disabled=%t)",
		uri.Name, strings.Join(body.SystemRoles, ","), strings.Join(body.Roles, ","), strings.Join(body.Environments, ","), body.Disabled)
	if !h.requireIAMSign(c, "user.update", uri.Name, body, summary) {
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
	httpserver.WriteJSON(c, http.StatusOK, u)
}

func (h *Handler) resetPassword(c *gin.Context) {
	name, ok := h.confirmReset(c, "user_reset_password")
	if !ok {
		return
	}
	temp, err := h.Directory.ResetPassword(c.Request.Context(), name)
	if err != nil {
		h.accountProblem(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{"password": temp})
}

func (h *Handler) resetTOTP(c *gin.Context) {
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

func (h *Handler) confirmReset(c *gin.Context, action string) (string, bool) {
	var uri UserURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "user not found")
		return "", false
	}
	self := httpserver.Actor(c)
	if uri.Name == self.Subject {
		httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict,
			"you cannot reset your own account: change your password in your account settings, or recover a lost TOTP with the airlock CLI")
		return "", false
	}
	var body ResetRequest
	if err := c.ShouldBindWith(&body, httpserver.StrictJSON{}); err != nil {
		httpserver.ProblemTOTPInvalid(c, http.StatusForbidden)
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
			Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: self.Subject, Agent: broker.AgentConsole,
			Tool: action, Decision: string(broker.DecisionDeny), Reason: uri.Name, Result: httpserver.AuditTOTPRejected,
		}
		_ = h.writeAudit(c.Request.Context(), event)
		httpserver.ProblemTOTPInvalid(c, http.StatusForbidden)
		return "", false
	}
	return uri.Name, true
}

func sameScopeMap(a, b map[string][]string) bool {
	norm := func(m map[string][]string) map[string][]string {
		out := map[string][]string{}
		for k, v := range m {
			if len(v) == 0 {
				continue
			}
			if slices.Contains(v, "*") {
				out[k] = []string{"*"}
				continue
			}
			out[k] = v
		}
		return out
	}
	na, nb := norm(a), norm(b)
	if len(na) != len(nb) {
		return false
	}
	for k, va := range na {
		vb, ok := nb[k]
		if !ok || !sameSet(va, vb, true) {
			return false
		}
	}
	return true
}
