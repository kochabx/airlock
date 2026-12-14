package ingress

import (
	"context"
	"net/http"

	"github.com/kochabx/airlock/internal/broker"

	"github.com/gin-gonic/gin"
)

// RegistryView is the tool registry as one caller sees it: the tools that are live.
type RegistryView struct {
	Tools []RegistryTool `json:"tools"`
}

// RegistryTool is one live tool. Available is whether the caller may call it
// with their own roles; administrators also see tools reserved for others.
type RegistryTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Upstream    string         `json:"upstream"`
	Protocol    string         `json:"protocol"`
	Access      string         `json:"access"`
	Scope       string         `json:"scope"`
	Impact      string         `json:"impact,omitempty"`
	Approval    bool           `json:"approval"`
	Roles       []string       `json:"roles"`
	Team        string         `json:"team,omitempty"`
	Category    string         `json:"category,omitempty"`
	InputSchema map[string]any `json:"inputSchema,omitempty"`
	Available   bool           `json:"available"`
	Status      string         `json:"status,omitempty"`
}

// RegistrySource builds the registry for a caller.
type RegistrySource func(ctx context.Context, p broker.Principal) (RegistryView, error)

// registry serves GET /registry.
func (h *HTTP) registry(c *gin.Context) {
	principal := c.MustGet(principalCtxKeyName).(broker.Principal)
	view, err := h.Registry(c.Request.Context(), principal)
	if err != nil {
		h.logger().Error("registry unavailable", "error", err)
		problem(c, http.StatusServiceUnavailable, "registry_unavailable", "the tool registry is unavailable")
		return
	}
	writeJSON(c, http.StatusOK, view)
}
