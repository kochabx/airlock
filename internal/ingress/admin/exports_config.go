package admin

import (
	"context"
	"encoding/json/jsontext"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
)

type ExportMutationRequest struct {
	Enabled  *bool          `json:"enabled"`
	Priority int64          `json:"priority"`
	Version  int64          `json:"version"`
	Spec     jsontext.Value `json:"spec"`
}

type ExportToolsBatchRequest struct {
	Items []manage.ExportToolBatchItem `json:"items"`
}

type ExportRuleReorderRequest struct {
	IDs []string `json:"ids"`
}

type ExportPreviewRequest struct {
	Kind controlplane.ExportKind `json:"kind"`
	Spec jsontext.Value          `json:"spec"`
}

// ExportsConfigManager manages dynamic tools, rules, resources, prompts,
// previews and declarative config import/export.
type ExportsConfigManager interface {
	List(ctx context.Context, kind controlplane.ExportKind) ([]controlplane.ExportRecord, error)
	PutTool(ctx context.Context, name string, spec jsontext.Value, enabled bool, version int64, actor string) (controlplane.ExportRecord, error)
	BatchPutTools(ctx context.Context, items []manage.ExportToolBatchItem, actor string) ([]controlplane.ExportRecord, error)
	Delete(ctx context.Context, kind controlplane.ExportKind, id string, version int64) error
	CreateRule(ctx context.Context, spec jsontext.Value, enabled bool, actor string) (controlplane.ExportRecord, error)
	UpdateRule(ctx context.Context, id string, spec jsontext.Value, enabled bool, priority, version int64, actor string) (controlplane.ExportRecord, error)
	ReorderRules(ctx context.Context, ids []string, actor string) error
	PutResource(ctx context.Context, name string, spec jsontext.Value, enabled bool, version int64, actor string) (controlplane.ExportRecord, error)
	PutPrompt(ctx context.Context, name string, spec jsontext.Value, enabled bool, version int64, actor string) (controlplane.ExportRecord, error)
	Preview(ctx context.Context, kind controlplane.ExportKind, spec jsontext.Value) (controlplane.ExportPreviewResult, error)
	ImportYAML(ctx context.Context, raw []byte, mode, actor string) (int, error)
	ExportYAML(ctx context.Context) ([]byte, error)
}

func mountExportsConfig(observe, admin *gin.RouterGroup, h *Handler) {
	if h.ExportsConfig == nil {
		return
	}
	listKind := func(kind controlplane.ExportKind) gin.HandlerFunc {
		return func(c *gin.Context) {
			items, err := h.ExportsConfig.List(c.Request.Context(), kind)
			if err != nil {
				h.exportCfgError(c, err)
				return
			}
			httpserver.WriteJSON(c, http.StatusOK, map[string]any{"items": items})
		}
	}

	observe.GET("/exports/tools", listKind(controlplane.ExportKindTool))
	admin.POST("/exports/tools/batch", httpserver.LimitBody(1<<20), func(c *gin.Context) {
		req, ok := bindStrictJSON[ExportToolsBatchRequest](c, "invalid JSON body")
		if !ok {
			return
		}
		if !h.adminGuard(c, "export_tool_batch", "tools") {
			return
		}
		items, err := h.ExportsConfig.BatchPutTools(c.Request.Context(), req.Items, httpserver.Actor(c).Subject)
		if err != nil {
			h.exportCfgError(c, err)
			return
		}
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusOK, map[string]any{"items": items})
	})
	admin.PUT("/exports/tools/:name", httpserver.LimitBody(256<<10), func(c *gin.Context) {
		req, ok := bindStrictJSON[ExportMutationRequest](c, "invalid JSON body")
		if !ok {
			return
		}
		name := c.Param("name")
		if !h.adminGuard(c, "export_tool_put", name) {
			return
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		rec, err := h.ExportsConfig.PutTool(c.Request.Context(), name, req.Spec, enabled, req.Version, httpserver.Actor(c).Subject)
		if err != nil {
			h.exportCfgError(c, err)
			return
		}
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusOK, rec)
	})
	admin.DELETE("/exports/tools/:name", h.deleteExportHandler(controlplane.ExportKindTool, "export_tool_delete", "name"))

	observe.GET("/exports/rules", listKind(controlplane.ExportKindRule))
	admin.POST("/exports/rules", httpserver.LimitBody(256<<10), func(c *gin.Context) {
		req, ok := bindStrictJSON[ExportMutationRequest](c, "invalid JSON body")
		if !ok {
			return
		}
		if !h.adminGuard(c, "export_rule_create", "rules") {
			return
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		rec, err := h.ExportsConfig.CreateRule(c.Request.Context(), req.Spec, enabled, httpserver.Actor(c).Subject)
		if err != nil {
			h.exportCfgError(c, err)
			return
		}
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusCreated, rec)
	})
	admin.PUT("/exports/rules/:id", httpserver.LimitBody(256<<10), func(c *gin.Context) {
		req, ok := bindStrictJSON[ExportMutationRequest](c, "invalid JSON body")
		if !ok {
			return
		}
		id := c.Param("id")
		if !h.adminGuard(c, "export_rule_update", id) {
			return
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		rec, err := h.ExportsConfig.UpdateRule(c.Request.Context(), id, req.Spec, enabled, req.Priority, req.Version, httpserver.Actor(c).Subject)
		if err != nil {
			h.exportCfgError(c, err)
			return
		}
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusOK, rec)
	})
	admin.DELETE("/exports/rules/:id", h.deleteExportHandler(controlplane.ExportKindRule, "export_rule_delete", "id"))
	admin.POST("/exports/rules/reorder", httpserver.LimitBody(64<<10), func(c *gin.Context) {
		req, ok := bindStrictJSON[ExportRuleReorderRequest](c, "invalid JSON body")
		if !ok {
			return
		}
		if !h.adminGuard(c, "export_rule_reorder", "rules") {
			return
		}
		if err := h.ExportsConfig.ReorderRules(c.Request.Context(), req.IDs, httpserver.Actor(c).Subject); err != nil {
			h.exportCfgError(c, err)
			return
		}
		markSyncPending(c)
		c.Status(http.StatusNoContent)
	})

	observe.GET("/exports/resources", listKind(controlplane.ExportKindResource))
	admin.PUT("/exports/resources/:name", httpserver.LimitBody(128<<10), func(c *gin.Context) {
		req, ok := bindStrictJSON[ExportMutationRequest](c, "invalid JSON body")
		if !ok {
			return
		}
		name := c.Param("name")
		if !h.adminGuard(c, "export_resource_put", name) {
			return
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		rec, err := h.ExportsConfig.PutResource(c.Request.Context(), name, req.Spec, enabled, req.Version, httpserver.Actor(c).Subject)
		if err != nil {
			h.exportCfgError(c, err)
			return
		}
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusOK, rec)
	})
	admin.DELETE("/exports/resources/:name", h.deleteExportHandler(controlplane.ExportKindResource, "export_resource_delete", "name"))

	observe.GET("/exports/prompts", listKind(controlplane.ExportKindPrompt))
	admin.PUT("/exports/prompts/:name", httpserver.LimitBody(128<<10), func(c *gin.Context) {
		req, ok := bindStrictJSON[ExportMutationRequest](c, "invalid JSON body")
		if !ok {
			return
		}
		name := c.Param("name")
		if !h.adminGuard(c, "export_prompt_put", name) {
			return
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		rec, err := h.ExportsConfig.PutPrompt(c.Request.Context(), name, req.Spec, enabled, req.Version, httpserver.Actor(c).Subject)
		if err != nil {
			h.exportCfgError(c, err)
			return
		}
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusOK, rec)
	})
	admin.DELETE("/exports/prompts/:name", h.deleteExportHandler(controlplane.ExportKindPrompt, "export_prompt_delete", "name"))

	observe.POST("/exports/preview", httpserver.LimitBody(256<<10), func(c *gin.Context) {
		req, ok := bindStrictJSON[ExportPreviewRequest](c, "invalid JSON body")
		if !ok {
			return
		}
		res, err := h.ExportsConfig.Preview(c.Request.Context(), req.Kind, req.Spec)
		if err != nil {
			h.exportCfgError(c, err)
			return
		}
		httpserver.WriteJSON(c, http.StatusOK, res)
	})

	admin.POST("/config/import", httpserver.LimitBody(1<<20), func(c *gin.Context) {
		raw, err := io.ReadAll(c.Request.Body)
		if err != nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "failed to read import body")
			return
		}
		mode := c.DefaultQuery("mode", "create-only")
		if !h.adminGuard(c, "config_import", mode) {
			return
		}
		n, err := h.ExportsConfig.ImportYAML(c.Request.Context(), raw, mode, httpserver.Actor(c).Subject)
		if err != nil {
			h.exportCfgError(c, err)
			return
		}
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusOK, map[string]any{"imported": n, "mode": mode})
	})

	observe.GET("/config/export", func(c *gin.Context) {
		raw, err := h.ExportsConfig.ExportYAML(c.Request.Context())
		if err != nil {
			h.exportCfgError(c, err)
			return
		}
		c.Data(http.StatusOK, "application/yaml; charset=utf-8", raw)
	})
}

func (h *Handler) deleteExportHandler(kind controlplane.ExportKind, action, param string) gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.Param(param)
		if !h.adminGuard(c, action, id) {
			return
		}
		if err := h.ExportsConfig.Delete(c.Request.Context(), kind, id, 0); err != nil {
			h.exportCfgError(c, err)
			return
		}
		markSyncPending(c)
		c.Status(http.StatusNoContent)
	}
}

func (h *Handler) exportCfgError(c *gin.Context, err error) {
	mapDomainError(c, h.logger(), err,
		"dynamic export operation failed", "export operation failed",
		errorMapping{controlplane.ErrExportNotFound, http.StatusNotFound, httpserver.CodeNotFound},
		errorMapping{controlplane.ErrExportConflict, http.StatusConflict, httpserver.CodeConflict},
		errorMapping{controlplane.ErrExportInvalid, http.StatusBadRequest, httpserver.CodeInvalidRequest},
		errorMapping{controlplane.ErrExportDisabled, http.StatusServiceUnavailable, httpserver.CodeUnavailable},
	)
}
