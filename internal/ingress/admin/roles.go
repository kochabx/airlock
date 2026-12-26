package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
)

type RoleRequest struct {
	Name        string               `json:"name,omitempty"`
	Description string               `json:"description"`
	Enabled     bool                 `json:"enabled"`
	Permissions []iam.RolePermission `json:"permissions"`
	Version     int64                `json:"version,omitempty"`
}

type RoleManager interface {
	List(context.Context) ([]iam.RoleView, error)
	Get(context.Context, string) (iam.RoleView, error)
	Preview([]iam.RolePermission) (iam.RolePreview, error)
	BoundCount(context.Context, string) (int, error)
	Create(context.Context, RoleRequest, string) (iam.Role, error)
	Update(context.Context, string, RoleRequest, string) (iam.Role, error)
	Delete(context.Context, string, bool, string) error
}

func (h *Handler) mountRoles(observe, admin *gin.RouterGroup) {
	if h.Roles == nil {
		return
	}
	observe.GET("/roles", h.listRoles)
	observe.GET("/roles/:name", h.getRole)
	observe.POST("/roles/preview", httpserver.LimitBody(128<<10), h.previewRole)
	admin.POST("/roles", httpserver.LimitBody(128<<10), h.putRole)
	admin.PUT("/roles/:name", httpserver.LimitBody(128<<10), h.putRole)
	admin.DELETE("/roles/:name", h.deleteRole)
}

func (h *Handler) listRoles(c *gin.Context) {
	roles, err := h.Roles.List(c.Request.Context())
	if err != nil {
		h.roleError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{"roles": roles})
}

func (h *Handler) getRole(c *gin.Context) {
	role, err := h.Roles.Get(c.Request.Context(), c.Param("name"))
	if err != nil {
		h.roleError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, role)
}

func (h *Handler) previewRole(c *gin.Context) {
	var req struct {
		Permissions []iam.RolePermission `json:"permissions"`
	}
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{}); err != nil {
		h.roleError(c, iam.ErrRoleInvalid)
		return
	}
	preview, err := h.Roles.Preview(req.Permissions)
	if err != nil {
		h.roleError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, preview)
}

func (h *Handler) putRole(c *gin.Context) {
	var req RoleRequest
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{}); err != nil {
		h.roleError(c, iam.ErrRoleInvalid)
		return
	}
	ctx := c.Request.Context()
	subject := httpserver.Actor(c).Subject
	name := c.Param("name")
	var result iam.Role
	var err error
	status := http.StatusOK
	if name == "" {
		if !h.roleAdminGuard(c, "role_create", req.Name) {
			return
		}
		result, err = h.Roles.Create(ctx, req, subject)
		status = http.StatusCreated
	} else {
		count, countErr := h.Roles.BoundCount(ctx, name)
		if countErr != nil {
			h.roleError(c, countErr)
			return
		}
		if count > 0 && h.ChangeGuard != nil {
			summary := fmt.Sprintf("update role %s (%d bound accounts)", name, count)
			if !h.requireChangeSign(c, "iam", "role.update", name, req, summary) {
				return
			}
			if _, ok := h.adminAudit(c, "role_update", name); !ok {
				return
			}
		} else {
			if !h.roleAdminGuard(c, "role_update", name) {
				return
			}
		}
		result, err = h.Roles.Update(ctx, name, req, subject)
	}
	if err != nil {
		h.roleError(c, err)
		return
	}
	markSyncPending(c)
	httpserver.WriteJSON(c, status, result)
}

func (h *Handler) deleteRole(c *gin.Context) {
	name := c.Param("name")
	if !h.roleAdminGuard(c, "role_delete", name) {
		return
	}
	if err := h.Roles.Delete(c.Request.Context(), name, c.Query("force") == "true", httpserver.Actor(c).Subject); err != nil {
		h.roleError(c, err)
		return
	}
	markSyncPending(c)
	c.Status(http.StatusNoContent)
}

func (h *Handler) roleError(c *gin.Context, err error) {
	var refs *iam.RoleReferenced
	switch {
	case errors.As(err, &refs):
		httpserver.WriteJSON(c, http.StatusConflict, gin.H{"error": "role_referenced", "message": err.Error(), "accounts": refs.Accounts})
	case errors.Is(err, iam.ErrRoleConflict):
		httpserver.Problem(c, http.StatusConflict, "role_conflict", err.Error())
	case errors.Is(err, iam.ErrRoleInvalid):
		httpserver.Problem(c, http.StatusBadRequest, "invalid_role", err.Error())
	case errors.Is(err, iam.ErrRoleNotFound):
		httpserver.Problem(c, http.StatusNotFound, "role_not_found", err.Error())
	default:
		h.logger().Error("role operation failed", "error", err)
		httpserver.Problem(c, http.StatusInternalServerError, "role_operation_failed", "role operation failed")
	}
}

func (h *Handler) roleAdminGuard(c *gin.Context, action, name string) bool {
	if h.TOTP == nil {
		httpserver.Problem(c, http.StatusServiceUnavailable, httpserver.CodeTOTPUnavailable, "administrator TOTP is unavailable")
		return false
	}
	return h.adminGuard(c, action, name)
}
