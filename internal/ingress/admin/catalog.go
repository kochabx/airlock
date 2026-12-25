package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
)

// ToolsView is the tool registry as one caller sees it: the tools that are live.
type ToolsView = brokercp.ToolsView

// ToolView is one live tool. Available is whether the caller may call it
// with their own roles; administrators also see tools reserved for others.
type ToolView = brokercp.ToolView

// ToolsSource builds the visible tool list for a caller.
type ToolsSource func(ctx context.Context, p broker.Principal) (ToolsView, error)

// CatalogManager drives unified tools, variants, resources, and prompts.
type CatalogManager interface {
	ListTools(ctx context.Context, upstream string, state brokercp.ToolState) ([]brokercp.ToolRecord, error)
	GetTool(ctx context.Context, upstream, downstream string) (brokercp.ToolRecord, error)
	ListVariants(ctx context.Context, upstream, downstream string) ([]brokercp.ToolVariant, error)
	UpsertToolSpec(ctx context.Context, upstream, downstream string, spec brokercp.ToolSpec, actor string, expectedVersion int64) (brokercp.ToolRecord, error)
	ApproveTool(ctx context.Context, upstream, downstream, expectedSHA256 string, spec *brokercp.ToolSpec, actor string, expectedVersion int64) (brokercp.ToolRecord, error)
	DisableTool(ctx context.Context, upstream, downstream, actor string, expectedVersion int64) (brokercp.ToolRecord, error)
	RejectTool(ctx context.Context, upstream, downstream, actor string, expectedVersion int64) (brokercp.ToolRecord, error)
	PutVariant(ctx context.Context, v brokercp.ToolVariant, actor string, expectedVersion int64) (brokercp.ToolVariant, error)
	DeleteVariant(ctx context.Context, name, actor string, expectedVersion int64) error
	ListResources(ctx context.Context) ([]brokercp.ResourceRecord, error)
	PutResource(ctx context.Context, r brokercp.ResourceRecord, actor string, expectedVersion int64) (brokercp.ResourceRecord, error)
	DeleteResource(ctx context.Context, name string, expectedVersion int64) error
	ListPrompts(ctx context.Context) ([]brokercp.PromptRecord, error)
	PutPrompt(ctx context.Context, p brokercp.PromptRecord, actor string, expectedVersion int64) (brokercp.PromptRecord, error)
	DeletePrompt(ctx context.Context, name string, expectedVersion int64) error
}

// CatalogOps provides optional sync operations for the registry.
type CatalogOps interface {
	Sync(ctx context.Context) (added, drifted, approved int, err error)
}

type toolURI struct {
	Upstream   string `uri:"upstream" binding:"required,max=64"`
	Downstream string `uri:"downstream" binding:"required,max=128"`
}

type variantURI struct {
	Upstream   string `uri:"upstream" binding:"required,max=64"`
	Downstream string `uri:"downstream" binding:"required,max=128"`
	Name       string `uri:"name" binding:"required,max=64"`
}

type nameURI struct {
	Name string `uri:"name" binding:"required,max=64"`
}

type putToolSpecRequest struct {
	Version int64             `json:"version"`
	Spec    brokercp.ToolSpec `json:"spec"`
}

type approveToolRequest struct {
	SHA256  string             `json:"sha256"`
	Version int64              `json:"version"`
	Spec    *brokercp.ToolSpec `json:"spec,omitempty"`
}

type stateActionRequest struct {
	Version int64 `json:"version"`
}

type batchToolItem struct {
	Upstream   string `json:"upstream"`
	Downstream string `json:"downstream"`
	SHA256     string `json:"sha256,omitempty"`
	Version    int64  `json:"version,omitempty"`
}

type batchToolsRequest struct {
	Items []batchToolItem `json:"items"`
}

type batchToolFailure struct {
	Upstream   string `json:"upstream"`
	Downstream string `json:"downstream"`
	Error      string `json:"error"`
}

type putVariantRequest struct {
	Enabled *bool                `json:"enabled"`
	Version int64                `json:"version"`
	Spec    brokercp.VariantSpec `json:"spec"`
}

type putResourceRequest struct {
	Enabled *bool                 `json:"enabled"`
	Version int64                 `json:"version"`
	Spec    brokercp.ResourceSpec `json:"spec"`
}

type putPromptRequest struct {
	Enabled *bool               `json:"enabled"`
	Version int64               `json:"version"`
	Spec    brokercp.PromptSpec `json:"spec"`
}

type toolDetailResponse struct {
	Tool     brokercp.ToolRecord    `json:"tool"`
	Variants []brokercp.ToolVariant `json:"variants"`
}

// registry serves GET /registry.
func (h *Handler) registry(c *gin.Context) {
	principal := httpserver.Actor(c)
	view, err := h.Tools(c.Request.Context(), principal)
	if err != nil {
		h.logger().Error("registry unavailable", "error", err)
		httpserver.Problem(c, http.StatusServiceUnavailable, "tools_unavailable", "the tool registry is unavailable")
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, view)
}

func (h *Handler) mountRegistryAdmin(observe, adminGroup *gin.RouterGroup) {
	if h.Catalog != nil {
		observe.GET("/tools", h.listCatalogTools)
		observe.GET("/tools/:upstream/:downstream", h.getCatalogTool)
		adminGroup.PUT("/tools/:upstream/:downstream", httpserver.LimitBody(256<<10), h.putCatalogToolSpec)
		adminGroup.POST("/tools/approve", httpserver.LimitBody(256<<10), h.batchApproveCatalogTools)
		adminGroup.POST("/tools/reject", httpserver.LimitBody(256<<10), h.batchRejectCatalogTools)
		adminGroup.POST("/tools/:upstream/:downstream/approve", httpserver.LimitBody(256<<10), h.approveCatalogTool)
		adminGroup.POST("/tools/:upstream/:downstream/disable", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.disableCatalogTool)
		adminGroup.POST("/tools/:upstream/:downstream/reject", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.rejectCatalogTool)
		adminGroup.PUT("/tools/:upstream/:downstream/variants/:name", httpserver.LimitBody(128<<10), h.putCatalogVariant)
		adminGroup.DELETE("/tools/:upstream/:downstream/variants/:name", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.deleteCatalogVariant)

		observe.GET("/resources", h.listCatalogResources)
		adminGroup.PUT("/resources/:name", httpserver.LimitBody(128<<10), h.putCatalogResource)
		adminGroup.DELETE("/resources/:name", h.deleteCatalogResource)

		observe.GET("/prompts", h.listCatalogPrompts)
		adminGroup.PUT("/prompts/:name", httpserver.LimitBody(128<<10), h.putCatalogPrompt)
		adminGroup.DELETE("/prompts/:name", h.deleteCatalogPrompt)
	}
	if h.CatalogOps != nil {
		adminGroup.POST("/tools/sync", h.syncCatalog)
	}
}

func (h *Handler) listCatalogTools(c *gin.Context) {
	upstream := c.Query("upstream")
	state := brokercp.ToolState(c.Query("state"))
	if state != "" && !brokercp.ValidToolState(state) {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid tool state filter")
		return
	}
	items, err := h.Catalog.ListTools(c.Request.Context(), upstream, state)
	if err != nil {
		h.catalogError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{"tools": items})
}

func (h *Handler) getCatalogTool(c *gin.Context) {
	var uri toolURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid tool identifier")
		return
	}
	rec, err := h.Catalog.GetTool(c.Request.Context(), uri.Upstream, uri.Downstream)
	if err != nil {
		h.catalogError(c, err)
		return
	}
	variants, err := h.Catalog.ListVariants(c.Request.Context(), uri.Upstream, uri.Downstream)
	if err != nil {
		h.catalogError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, toolDetailResponse{Tool: rec, Variants: variants})
}

func (h *Handler) putCatalogToolSpec(c *gin.Context) {
	var uri toolURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid tool identifier")
		return
	}
	var req putToolSpecRequest
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
		return
	}
	cur, err := h.Catalog.GetTool(c.Request.Context(), uri.Upstream, uri.Downstream)
	if err != nil && !errors.Is(err, brokercp.ErrToolNotFound) {
		h.catalogError(c, err)
		return
	}
	if err == nil && brokercp.RequiresSignForSpecUpdate(cur, req.Spec) {
		target := uri.Upstream + "/" + uri.Downstream
		summary := fmt.Sprintf("update active tool spec %s (access=%s, scope=%s)", target, req.Spec.Access, req.Spec.Scope)
		if !h.requireChangeSign(c, "catalog", "tool.spec.update", target, req, summary) {
			return
		}
	}
	rec, err := h.Catalog.UpsertToolSpec(c.Request.Context(), uri.Upstream, uri.Downstream, req.Spec, httpserver.Actor(c).Subject, req.Version)
	if err != nil {
		h.catalogError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, rec)
}

func (h *Handler) approveCatalogTool(c *gin.Context) {
	var uri toolURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid tool identifier")
		return
	}
	var req approveToolRequest
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{Optional: true}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
		return
	}
	target := uri.Upstream + "/" + uri.Downstream
	summary := fmt.Sprintf("approve and activate tool %s (sha256=%s)", target, req.SHA256)
	if !h.requireChangeSign(c, "catalog", "tool.approve", target, req, summary) {
		return
	}
	rec, err := h.Catalog.ApproveTool(c.Request.Context(), uri.Upstream, uri.Downstream, req.SHA256, req.Spec, httpserver.Actor(c).Subject, req.Version)
	if err != nil {
		h.catalogError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, rec)
}

func (h *Handler) disableCatalogTool(c *gin.Context) {
	var uri toolURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid tool identifier")
		return
	}
	if !h.adminGuard(c, "catalog.tool.disable", uri.Upstream+"/"+uri.Downstream) {
		return
	}
	var req stateActionRequest
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{Optional: true}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
		return
	}
	rec, err := h.Catalog.DisableTool(c.Request.Context(), uri.Upstream, uri.Downstream, httpserver.Actor(c).Subject, req.Version)
	if err != nil {
		h.catalogError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, rec)
}

func (h *Handler) rejectCatalogTool(c *gin.Context) {
	var uri toolURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid tool identifier")
		return
	}
	if !h.adminGuard(c, "catalog.tool.reject", uri.Upstream+"/"+uri.Downstream) {
		return
	}
	var req stateActionRequest
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{Optional: true}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
		return
	}
	rec, err := h.Catalog.RejectTool(c.Request.Context(), uri.Upstream, uri.Downstream, httpserver.Actor(c).Subject, req.Version)
	if err != nil {
		h.catalogError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, rec)
}

func validateBatchToolItems(items []batchToolItem) error {
	if len(items) == 0 {
		return errors.New("items must not be empty")
	}
	if len(items) > 200 {
		return errors.New("items must not exceed 200")
	}
	for i, item := range items {
		if item.Upstream == "" || item.Downstream == "" {
			return fmt.Errorf("items[%d]: upstream and downstream are required", i)
		}
	}
	return nil
}

func (h *Handler) batchApproveCatalogTools(c *gin.Context) {
	var req batchToolsRequest
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
		return
	}
	if err := validateBatchToolItems(req.Items); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
		return
	}
	summary := fmt.Sprintf("batch approve and activate %d tool(s)", len(req.Items))
	if !h.requireChangeSign(c, "catalog", "tool.batch_approve", "catalog", req, summary) {
		return
	}
	actor := httpserver.Actor(c).Subject
	approved := make([]brokercp.ToolRecord, 0, len(req.Items))
	failed := make([]batchToolFailure, 0)
	for _, item := range req.Items {
		rec, err := h.Catalog.ApproveTool(c.Request.Context(), item.Upstream, item.Downstream, item.SHA256, nil, actor, item.Version)
		if err != nil {
			failed = append(failed, batchToolFailure{
				Upstream:   item.Upstream,
				Downstream: item.Downstream,
				Error:      err.Error(),
			})
			continue
		}
		approved = append(approved, rec)
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{
		"approved": approved,
		"failed":   failed,
	})
}

func (h *Handler) batchRejectCatalogTools(c *gin.Context) {
	var req batchToolsRequest
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
		return
	}
	if err := validateBatchToolItems(req.Items); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
		return
	}
	if !h.adminGuard(c, "catalog.tool.batch_reject", fmt.Sprintf("%d tools", len(req.Items))) {
		return
	}
	actor := httpserver.Actor(c).Subject
	rejected := make([]brokercp.ToolRecord, 0, len(req.Items))
	failed := make([]batchToolFailure, 0)
	for _, item := range req.Items {
		rec, err := h.Catalog.RejectTool(c.Request.Context(), item.Upstream, item.Downstream, actor, item.Version)
		if err != nil {
			failed = append(failed, batchToolFailure{
				Upstream:   item.Upstream,
				Downstream: item.Downstream,
				Error:      err.Error(),
			})
			continue
		}
		rejected = append(rejected, rec)
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{
		"rejected": rejected,
		"failed":   failed,
	})
}

func (h *Handler) putCatalogVariant(c *gin.Context) {
	var uri variantURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid variant identifier")
		return
	}
	var req putVariantRequest
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
		return
	}
	target := uri.Upstream + "/" + uri.Downstream + "/" + uri.Name
	summary := fmt.Sprintf("upsert tool variant %s", target)
	if !h.requireChangeSign(c, "catalog", "variant.put", target, req, summary) {
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	out, err := h.Catalog.PutVariant(c.Request.Context(), brokercp.ToolVariant{
		Name:       uri.Name,
		Upstream:   uri.Upstream,
		Downstream: uri.Downstream,
		Enabled:    enabled,
		Spec:       req.Spec,
	}, httpserver.Actor(c).Subject, req.Version)
	if err != nil {
		h.catalogError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, out)
}

func (h *Handler) deleteCatalogVariant(c *gin.Context) {
	var uri variantURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid variant identifier")
		return
	}
	if !h.adminGuard(c, "catalog.variant.delete", uri.Name) {
		return
	}
	if err := h.Catalog.DeleteVariant(c.Request.Context(), uri.Name, httpserver.Actor(c).Subject, 0); err != nil {
		h.catalogError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *Handler) listCatalogResources(c *gin.Context) {
	items, err := h.Catalog.ListResources(c.Request.Context())
	if err != nil {
		h.catalogError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{"resources": items})
}

func (h *Handler) putCatalogResource(c *gin.Context) {
	var uri nameURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid resource name")
		return
	}
	var req putResourceRequest
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	out, err := h.Catalog.PutResource(c.Request.Context(), brokercp.ResourceRecord{
		Name:     uri.Name,
		Upstream: req.Spec.Upstream,
		Enabled:  enabled,
		Spec:     req.Spec,
	}, httpserver.Actor(c).Subject, req.Version)
	if err != nil {
		h.catalogError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, out)
}

func (h *Handler) deleteCatalogResource(c *gin.Context) {
	var uri nameURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid resource name")
		return
	}
	if err := h.Catalog.DeleteResource(c.Request.Context(), uri.Name, 0); err != nil {
		h.catalogError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *Handler) listCatalogPrompts(c *gin.Context) {
	items, err := h.Catalog.ListPrompts(c.Request.Context())
	if err != nil {
		h.catalogError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{"prompts": items})
}

func (h *Handler) putCatalogPrompt(c *gin.Context) {
	var uri nameURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid prompt name")
		return
	}
	var req putPromptRequest
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	out, err := h.Catalog.PutPrompt(c.Request.Context(), brokercp.PromptRecord{
		Name:     uri.Name,
		Upstream: req.Spec.Upstream,
		Enabled:  enabled,
		Spec:     req.Spec,
	}, httpserver.Actor(c).Subject, req.Version)
	if err != nil {
		h.catalogError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, out)
}

func (h *Handler) deleteCatalogPrompt(c *gin.Context) {
	var uri nameURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid prompt name")
		return
	}
	if err := h.Catalog.DeletePrompt(c.Request.Context(), uri.Name, 0); err != nil {
		h.catalogError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *Handler) syncCatalog(c *gin.Context) {
	added, drifted, approved, err := h.CatalogOps.Sync(c.Request.Context())
	if err != nil {
		h.logger().Error("catalog sync failed", "error", err)
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{
		"added":    added,
		"drifted":  drifted,
		"approved": approved,
	})
}

func (h *Handler) catalogError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, brokercp.ErrToolNotFound):
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, err.Error())
	case errors.Is(err, brokercp.ErrToolConflict):
		httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict, err.Error())
	case errors.Is(err, brokercp.ErrToolInvalid):
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
	case errors.Is(err, brokercp.ErrCatalogDisabled):
		httpserver.Problem(c, http.StatusServiceUnavailable, "catalog_unavailable", err.Error())
	default:
		h.logger().Error("catalog operation failed", "error", err)
		httpserver.ProblemInternal(c)
	}
}
