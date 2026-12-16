package admin

import (
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"context"
	"encoding/json/jsontext"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker/controlplane"
)

// GovernanceManager is the management-plane interface for Phase 2 & 3 runtime governance.
type GovernanceManager interface {
	GetEgress(ctx context.Context) (jsontext.Value, error)
	UpdateEgress(ctx context.Context, raw jsontext.Value, actor string) (jsontext.Value, error)
	PreviewEgress(ctx context.Context, text string) controlplane.EgressPreviewResult

	GetEnvironment(ctx context.Context) (string, error)
	UpdateEnvironment(ctx context.Context, env, actor string) (string, error)

	ListAssets(ctx context.Context) ([]controlplane.AssetRecord, error)
	PutAsset(ctx context.Context, rec controlplane.AssetRecord, actor string) error
	DeleteAsset(ctx context.Context, name, actor string) error

	GetLimits(ctx context.Context) (jsontext.Value, error)
	UpdateLimits(ctx context.Context, raw jsontext.Value, actor string) (jsontext.Value, error)

	ListLLMRoutes(ctx context.Context) ([]controlplane.NamedJSONRecord, error)
	PutLLMRoute(ctx context.Context, name string, spec jsontext.Value, actor string) error
	DeleteLLMRoute(ctx context.Context, name, actor string) error

	ListA2AAgents(ctx context.Context) ([]controlplane.NamedJSONRecord, error)
	PutA2AAgent(ctx context.Context, name string, spec jsontext.Value, actor string) error
	DeleteA2AAgent(ctx context.Context, name, actor string) error

	ListComposites(ctx context.Context) ([]controlplane.NamedJSONRecord, error)
	PutComposite(ctx context.Context, name string, spec jsontext.Value, actor string) error
	DeleteComposite(ctx context.Context, name, actor string) error

	GetNotify(ctx context.Context) (jsontext.Value, error)
	UpdateNotify(ctx context.Context, raw jsontext.Value, actor string) (jsontext.Value, error)
	TestNotify(ctx context.Context, msg string) controlplane.NotifyTestResult

	ListPolicies(ctx context.Context) ([]controlplane.CustomPolicyRecord, error)
	PutPolicy(ctx context.Context, rec controlplane.CustomPolicyRecord, actor string) (controlplane.CustomPolicyRecord, error)
	DeletePolicy(ctx context.Context, name, actor string) error
}

func (h *Handler) mountGovernance(observe, admin *gin.RouterGroup) {
	if h.Governance == nil {
		return
	}
	// Egress
	observe.GET("/governance/egress", func(c *gin.Context) {
		raw, err := h.Governance.GetEgress(c.Request.Context())
		if err != nil {
			h.govError(c, err)
			return
		}
		httpserver.WriteJSON(c, http.StatusOK, raw)
	})
	admin.PUT("/governance/egress", httpserver.LimitBody(256<<10), func(c *gin.Context) {
		var raw jsontext.Value
		if err := c.ShouldBindWith(&raw, httpserver.StrictJSON{}); err != nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid egress JSON")
			return
		}
		if !h.adminGuard(c, "governance_egress_update", "egress") {
			return
		}
		out, err := h.Governance.UpdateEgress(c.Request.Context(), raw, httpserver.Actor(c).Subject)
		if err != nil {
			h.govError(c, err)
			return
		}
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusOK, out)
	})
	admin.POST("/governance/egress/preview", httpserver.LimitBody(256<<10), func(c *gin.Context) {
		var req controlplane.EgressPreviewRequest
		if err := c.ShouldBindWith(&req, httpserver.StrictJSON{}); err != nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid preview payload")
			return
		}
		httpserver.WriteJSON(c, http.StatusOK, h.Governance.PreviewEgress(c.Request.Context(), req.Text))
	})

	// Environment
	observe.GET("/governance/environment", func(c *gin.Context) {
		env, err := h.Governance.GetEnvironment(c.Request.Context())
		if err != nil {
			h.govError(c, err)
			return
		}
		httpserver.WriteJSON(c, http.StatusOK, map[string]string{"environment": env})
	})
	admin.PUT("/governance/environment", httpserver.LimitBody(httpserver.MaxSmallJSONBody), func(c *gin.Context) {
		var req struct {
			Environment string `json:"environment"`
		}
		if err := c.ShouldBindWith(&req, httpserver.StrictJSON{}); err != nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid environment payload")
			return
		}
		if !h.adminGuard(c, "governance_environment_update", req.Environment) {
			return
		}
		out, err := h.Governance.UpdateEnvironment(c.Request.Context(), req.Environment, httpserver.Actor(c).Subject)
		if err != nil {
			h.govError(c, err)
			return
		}
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusOK, map[string]string{"environment": out})
	})

	// Assets
	observe.GET("/governance/assets", func(c *gin.Context) {
		list, err := h.Governance.ListAssets(c.Request.Context())
		if err != nil {
			h.govError(c, err)
			return
		}
		httpserver.WriteJSON(c, http.StatusOK, map[string]any{"assets": list})
	})
	admin.PUT("/governance/assets/:name", httpserver.LimitBody(64<<10), func(c *gin.Context) {
		var rec controlplane.AssetRecord
		if err := c.ShouldBindWith(&rec, httpserver.StrictJSON{}); err != nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid asset payload")
			return
		}
		rec.Name = c.Param("name")
		if !h.adminGuard(c, "governance_asset_put", rec.Name) {
			return
		}
		if err := h.Governance.PutAsset(c.Request.Context(), rec, httpserver.Actor(c).Subject); err != nil {
			h.govError(c, err)
			return
		}
		rec.Version = 0 // The request version was a precondition. Read the list for the current version.
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusOK, rec)
	})
	admin.DELETE("/governance/assets/:name", func(c *gin.Context) {
		name := c.Param("name")
		if !h.adminGuard(c, "governance_asset_delete", name) {
			return
		}
		if err := h.Governance.DeleteAsset(c.Request.Context(), name, httpserver.Actor(c).Subject); err != nil {
			h.govError(c, err)
			return
		}
		markSyncPending(c)
		c.Status(http.StatusNoContent)
	})

	// Limits
	observe.GET("/governance/limits", func(c *gin.Context) {
		raw, err := h.Governance.GetLimits(c.Request.Context())
		if err != nil {
			h.govError(c, err)
			return
		}
		httpserver.WriteJSON(c, http.StatusOK, raw)
	})
	admin.PUT("/governance/limits", httpserver.LimitBody(64<<10), func(c *gin.Context) {
		var raw jsontext.Value
		if err := c.ShouldBindWith(&raw, httpserver.StrictJSON{}); err != nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid limits JSON")
			return
		}
		if !h.adminGuard(c, "governance_limits_update", "limits") {
			return
		}
		out, err := h.Governance.UpdateLimits(c.Request.Context(), raw, httpserver.Actor(c).Subject)
		if err != nil {
			h.govError(c, err)
			return
		}
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusOK, out)
	})

	// LLM Routes, A2A Agents, Composites
	h.mountNamedJSON(observe, admin, "/governance/llm/routes",
		h.Governance.ListLLMRoutes, h.Governance.PutLLMRoute, h.Governance.DeleteLLMRoute)
	h.mountNamedJSON(observe, admin, "/governance/a2a/agents",
		h.Governance.ListA2AAgents, h.Governance.PutA2AAgent, h.Governance.DeleteA2AAgent)
	h.mountNamedJSON(observe, admin, "/governance/composites",
		h.Governance.ListComposites, h.Governance.PutComposite, h.Governance.DeleteComposite)

	// Notify
	observe.GET("/governance/notify", func(c *gin.Context) {
		raw, err := h.Governance.GetNotify(c.Request.Context())
		if err != nil {
			h.govError(c, err)
			return
		}
		httpserver.WriteJSON(c, http.StatusOK, raw)
	})
	admin.PUT("/governance/notify", httpserver.LimitBody(128<<10), func(c *gin.Context) {
		var raw jsontext.Value
		if err := c.ShouldBindWith(&raw, httpserver.StrictJSON{}); err != nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid notify JSON")
			return
		}
		if !h.adminGuard(c, "governance_notify_update", "notify") {
			return
		}
		out, err := h.Governance.UpdateNotify(c.Request.Context(), raw, httpserver.Actor(c).Subject)
		if err != nil {
			h.govError(c, err)
			return
		}
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusOK, out)
	})
	admin.POST("/governance/notify/test", httpserver.LimitBody(httpserver.MaxSmallJSONBody), func(c *gin.Context) {
		var req controlplane.NotifyTestRequest
		if err := c.ShouldBindWith(&req, httpserver.StrictJSON{Optional: true}); err != nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid notify test payload")
			return
		}
		if !h.adminGuard(c, "governance_notify_test", "notify") {
			return
		}
		httpserver.WriteJSON(c, http.StatusOK, h.Governance.TestNotify(c.Request.Context(), req.Message))
	})

	// Custom OPA Policies
	observe.GET("/governance/policies", func(c *gin.Context) {
		list, err := h.Governance.ListPolicies(c.Request.Context())
		if err != nil {
			h.govError(c, err)
			return
		}
		httpserver.WriteJSON(c, http.StatusOK, map[string]any{"policies": list})
	})
	admin.PUT("/governance/policies/:name", httpserver.LimitBody(512<<10), func(c *gin.Context) {
		var rec controlplane.CustomPolicyRecord
		if err := c.ShouldBindWith(&rec, httpserver.StrictJSON{}); err != nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid policy payload")
			return
		}
		rec.Name = c.Param("name")
		if !h.adminGuard(c, "governance_policy_put", rec.Name) {
			return
		}
		saved, err := h.Governance.PutPolicy(c.Request.Context(), rec, httpserver.Actor(c).Subject)
		if err != nil {
			h.govError(c, err)
			return
		}
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusOK, saved)
	})
	admin.DELETE("/governance/policies/:name", func(c *gin.Context) {
		name := c.Param("name")
		if !h.adminGuard(c, "governance_policy_delete", name) {
			return
		}
		if err := h.Governance.DeletePolicy(c.Request.Context(), name, httpserver.Actor(c).Subject); err != nil {
			h.govError(c, err)
			return
		}
		markSyncPending(c)
		c.Status(http.StatusNoContent)
	})
}

func (h *Handler) mountNamedJSON(
	observe, admin *gin.RouterGroup,
	base string,
	listFn func(context.Context) ([]controlplane.NamedJSONRecord, error),
	putFn func(context.Context, string, jsontext.Value, string) error,
	delFn func(context.Context, string, string) error,
) {
	observe.GET(base, func(c *gin.Context) {
		items, err := listFn(c.Request.Context())
		if err != nil {
			h.govError(c, err)
			return
		}
		httpserver.WriteJSON(c, http.StatusOK, map[string]any{"items": items})
	})
	admin.PUT(base+"/:name", httpserver.LimitBody(256<<10), func(c *gin.Context) {
		var spec jsontext.Value
		if err := c.ShouldBindWith(&spec, httpserver.StrictJSON{}); err != nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid JSON body")
			return
		}
		name := c.Param("name")
		if !h.adminGuard(c, "governance_put", base+"/"+name) {
			return
		}
		if err := putFn(c.Request.Context(), name, spec, httpserver.Actor(c).Subject); err != nil {
			h.govError(c, err)
			return
		}
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusOK, map[string]any{"name": name, "spec": spec})
	})
	admin.DELETE(base+"/:name", func(c *gin.Context) {
		name := c.Param("name")
		if !h.adminGuard(c, "governance_delete", base+"/"+name) {
			return
		}
		if err := delFn(c.Request.Context(), name, httpserver.Actor(c).Subject); err != nil {
			h.govError(c, err)
			return
		}
		markSyncPending(c)
		c.Status(http.StatusNoContent)
	})
}

func (h *Handler) govError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, controlplane.ErrGovernanceNotFound):
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, err.Error())
	case errors.Is(err, controlplane.ErrGovernanceConflict):
		httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict, err.Error())
	case errors.Is(err, controlplane.ErrGovernanceInvalid):
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
	case errors.Is(err, controlplane.ErrGovernanceDisabled):
		httpserver.Problem(c, http.StatusServiceUnavailable, httpserver.CodeUnavailable, err.Error())
	default:
		h.logger().Error("governance operation failed", "error", err)
		httpserver.Problem(c, http.StatusInternalServerError, httpserver.CodeUnavailable, "governance operation failed")
	}
}
