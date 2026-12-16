package ingress

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
)

type RoleRequest struct {
	Name        string                  `json:"name,omitempty"`
	Description string                  `json:"description"`
	Enabled     bool                    `json:"enabled"`
	Permissions []broker.RolePermission `json:"permissions"`
	Version     int64                   `json:"version,omitempty"`
}

type RoleManager interface {
	List(context.Context) ([]broker.RoleView, error)
	Preview([]broker.RolePermission) (broker.RolePreview, error)
	Create(context.Context, RoleRequest, string) (broker.Role, error)
	Update(context.Context, string, RoleRequest, string) (broker.Role, error)
	Delete(context.Context, string, bool, string) error
}

func (h *HTTP) mountRoles(observe, admin *gin.RouterGroup) {
	if h.Roles == nil {
		return
	}
	observe.GET("/roles", h.listRoles)
	observe.GET("/roles/:name", h.listRoles)
	observe.POST("/roles/preview", limitBody(128<<10), h.previewRole)
	admin.POST("/roles", limitBody(128<<10), h.putRole)
	admin.PUT("/roles/:name", limitBody(128<<10), h.putRole)
	admin.DELETE("/roles/:name", h.deleteRole)
}

func (h *HTTP) listRoles(c *gin.Context) {
	roles, err := h.Roles.List(c.Request.Context())
	if err != nil {
		h.roleError(c, err)
		return
	}
	name := c.Param("name")
	if name == "" {
		writeJSON(c, http.StatusOK, gin.H{"roles": roles})
		return
	}
	for _, role := range roles {
		if role.Name == name {
			writeJSON(c, http.StatusOK, role)
			return
		}
	}
	h.roleError(c, broker.ErrRoleNotFound)
}

func (h *HTTP) previewRole(c *gin.Context) {
	var req struct {
		Permissions []broker.RolePermission `json:"permissions"`
	}
	if err := c.ShouldBindWith(&req, strictJSON{}); err != nil {
		h.roleError(c, broker.ErrRoleInvalid)
		return
	}
	preview, err := h.Roles.Preview(req.Permissions)
	if err != nil {
		h.roleError(c, err)
		return
	}
	writeJSON(c, http.StatusOK, preview)
}

func (h *HTTP) putRole(c *gin.Context) {
	var req RoleRequest
	if err := c.ShouldBindWith(&req, strictJSON{}); err != nil {
		h.roleError(c, broker.ErrRoleInvalid)
		return
	}
	ctx := c.Request.Context()
	subject := actor(c).Subject
	name := c.Param("name")
	var result broker.Role
	var err error
	status := http.StatusOK
	if name == "" {
		if !h.roleAdminGuard(c, "role_create", req.Name) {
			return
		}
		result, err = h.Roles.Create(ctx, req, subject)
		status = http.StatusCreated
	} else {
		if !h.roleAdminGuard(c, "role_update", name) {
			return
		}
		result, err = h.Roles.Update(ctx, name, req, subject)
	}
	if err != nil {
		h.roleError(c, err)
		return
	}
	markSyncPending(c)
	writeJSON(c, status, result)
}

func (h *HTTP) deleteRole(c *gin.Context) {
	name := c.Param("name")
	if !h.roleAdminGuard(c, "role_delete", name) {
		return
	}
	if err := h.Roles.Delete(c.Request.Context(), name, c.Query("force") == "true", actor(c).Subject); err != nil {
		h.roleError(c, err)
		return
	}
	markSyncPending(c)
	c.Status(http.StatusNoContent)
}

func (h *HTTP) roleError(c *gin.Context, err error) {
	var refs *broker.RoleReferenced
	switch {
	case errors.As(err, &refs):
		writeJSON(c, http.StatusConflict, gin.H{"error": "role_referenced", "message": err.Error(), "accounts": refs.Accounts})
	case errors.Is(err, broker.ErrRoleConflict):
		problem(c, http.StatusConflict, "role_conflict", err.Error())
	case errors.Is(err, broker.ErrRoleInvalid):
		problem(c, http.StatusBadRequest, "invalid_role", err.Error())
	case errors.Is(err, broker.ErrRoleNotFound):
		problem(c, http.StatusNotFound, "role_not_found", err.Error())
	default:
		h.logger().Error("role operation failed", "error", err)
		problem(c, http.StatusInternalServerError, "role_operation_failed", "role operation failed")
	}
}

func (h *HTTP) roleAdminGuard(c *gin.Context, action, name string) bool {
	if h.TOTP == nil {
		problem(c, http.StatusServiceUnavailable, codeTOTPUnavailable, "administrator TOTP is unavailable")
		return false
	}
	return h.adminGuard(c, action, name)
}
