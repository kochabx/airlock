package ingress

import (
	"context"
	"net/http"

	"github.com/kochabx/airlock/internal/broker"

	"github.com/gin-gonic/gin"
)

// RegistryView is the tool registry as one caller sees it: the tools that
// are live and the templates a team can onboard through a pull request.
type RegistryView struct {
	Tools     []RegistryTool     `json:"tools"`
	Templates []RegistryTemplate `json:"templates"`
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
}

// RegistryTemplate is one onboarding template with its GitOps snippets.
type RegistryTemplate struct {
	ID              string   `json:"id"`
	Title           string   `json:"title"`
	Category        string   `json:"category,omitempty"`
	Protocol        string   `json:"protocol"`
	Risk            string   `json:"risk"`
	Team            string   `json:"team,omitempty"`
	Description     string   `json:"description,omitempty"`
	Docs            string   `json:"docs,omitempty"`
	Credentials     []string `json:"credentials"`
	UpstreamSnippet string   `json:"upstreamSnippet"`
	ExportsSnippet  string   `json:"exportsSnippet,omitempty"`
	Policy          string   `json:"policy,omitempty"`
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
