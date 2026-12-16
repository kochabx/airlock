package admin

import (
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"context"
	"net/http"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"

	"github.com/gin-gonic/gin"
)

// RegistryView is the tool registry as one caller sees it: the tools that are live.
type RegistryView = brokercp.RegistryView

// RegistryTool is one live tool. Available is whether the caller may call it
// with their own roles; administrators also see tools reserved for others.
type RegistryTool = brokercp.RegistryTool

// RegistrySource builds the registry for a caller.
type RegistrySource func(ctx context.Context, p broker.Principal) (RegistryView, error)

// registry serves GET /registry.
func (h *Handler) registry(c *gin.Context) {
	principal := httpserver.Actor(c)
	view, err := h.Registry(c.Request.Context(), principal)
	if err != nil {
		h.logger().Error("registry unavailable", "error", err)
		httpserver.Problem(c, http.StatusServiceUnavailable, "registry_unavailable", "the tool registry is unavailable")
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, view)
}
