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

// UpstreamCreateRequest creates a dynamic upstream in the database overlay.
type UpstreamCreateRequest struct {
	Name     string            `json:"name"`
	Enabled  bool              `json:"enabled"`
	Upstream jsontext.Value    `json:"upstream"`
	Rules    jsontext.Value    `json:"rules"`
	Secrets  map[string]string `json:"secrets,omitempty"`
}

// UpstreamUpdateRequest updates a dynamic upstream using optimistic concurrency (version).
type UpstreamUpdateRequest struct {
	Enabled       bool                              `json:"enabled"`
	Version       int64                             `json:"version"`
	Upstream      jsontext.Value                    `json:"upstream"`
	Rules         jsontext.Value                    `json:"rules"`
	SecretAction  controlplane.UpstreamSecretAction `json:"secretAction"`
	Secrets       map[string]string                 `json:"secrets,omitempty"`
	SecretDeletes []string                          `json:"secretDeletes,omitempty"`
}

// UpstreamUpgradeRequest triggers an image pull & digest upgrade for a stdio container upstream.
type UpstreamUpgradeRequest struct {
	Image string `json:"image,omitempty"`
}

// UpstreamRollbackRequest rolls back a dynamic upstream to a historical version.
type UpstreamRollbackRequest struct {
	Version int64 `json:"version"`
}

// UpstreamManager is the management-plane interface for dynamic upstreams.
type UpstreamManager interface {
	Capabilities(ctx context.Context) controlplane.UpstreamCapabilities
	List(ctx context.Context) ([]controlplane.UpstreamRecord, error)
	Get(ctx context.Context, name string) (controlplane.UpstreamRecord, error)
	Create(ctx context.Context, req UpstreamCreateRequest, actor string) (controlplane.UpstreamRecord, error)
	Update(ctx context.Context, name string, req UpstreamUpdateRequest, actor string) (controlplane.UpstreamRecord, error)
	Delete(ctx context.Context, name, actor string) error
	Probe(ctx context.Context, name string) (controlplane.UpstreamProbeResult, error)
	Upgrade(ctx context.Context, name string, req UpstreamUpgradeRequest, actor string) (controlplane.UpstreamRecord, error)
	History(ctx context.Context, name string) ([]controlplane.UpstreamHistoryEntry, error)
	Rollback(ctx context.Context, name string, req UpstreamRollbackRequest, actor string) (controlplane.UpstreamRecord, error)
}

func (h *Handler) mountUpstreams(observe, admin *gin.RouterGroup) {
	if h.Upstreams == nil {
		return
	}
	observe.GET("/upstreams/capabilities", h.upstreamCapabilities)
	observe.GET("/upstreams", h.listUpstreams)
	observe.GET("/upstreams/:upstream", h.getUpstream)
	observe.GET("/upstreams/:upstream/history", h.upstreamHistory)

	admin.POST("/upstreams", httpserver.LimitBody(2<<20), h.createUpstream)
	admin.PUT("/upstreams/:upstream", httpserver.LimitBody(2<<20), h.updateUpstream)
	admin.DELETE("/upstreams/:upstream", h.deleteUpstream)
	admin.POST("/upstreams/:upstream/probe", h.probeUpstream)
	admin.POST("/upstreams/:upstream/upgrade", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.upgradeUpstream)
	admin.POST("/upstreams/:upstream/rollback", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.rollbackUpstream)
}

func (h *Handler) upstreamCapabilities(c *gin.Context) {
	httpserver.WriteJSON(c, http.StatusOK, h.Upstreams.Capabilities(c.Request.Context()))
}

func (h *Handler) listUpstreams(c *gin.Context) {
	list, err := h.Upstreams.List(c.Request.Context())
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, map[string]any{"upstreams": list})
}

func (h *Handler) getUpstream(c *gin.Context) {
	rec, err := h.Upstreams.Get(c.Request.Context(), c.Param("upstream"))
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, rec)
}

func (h *Handler) createUpstream(c *gin.Context) {
	var req UpstreamCreateRequest
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid upstream payload")
		return
	}
	if !h.adminGuard(c, "upstream_create", req.Name) {
		return
	}
	rec, err := h.Upstreams.Create(c.Request.Context(), req, httpserver.Actor(c).Subject)
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	markSyncPending(c)
	httpserver.WriteJSON(c, http.StatusCreated, rec)
}

func (h *Handler) updateUpstream(c *gin.Context) {
	var req UpstreamUpdateRequest
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid upstream update payload")
		return
	}
	name := c.Param("upstream")
	if !h.adminGuard(c, "upstream_update", name) {
		return
	}
	rec, err := h.Upstreams.Update(c.Request.Context(), name, req, httpserver.Actor(c).Subject)
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	markSyncPending(c)
	httpserver.WriteJSON(c, http.StatusOK, rec)
}

func (h *Handler) deleteUpstream(c *gin.Context) {
	name := c.Param("upstream")
	if !h.adminGuard(c, "upstream_delete", name) {
		return
	}
	if err := h.Upstreams.Delete(c.Request.Context(), name, httpserver.Actor(c).Subject); err != nil {
		h.upstreamError(c, err)
		return
	}
	markSyncPending(c)
	c.Status(http.StatusNoContent)
}

func (h *Handler) probeUpstream(c *gin.Context) {
	res, err := h.Upstreams.Probe(c.Request.Context(), c.Param("upstream"))
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, res)
}

func (h *Handler) upgradeUpstream(c *gin.Context) {
	var req UpstreamUpgradeRequest
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{Optional: true}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid upgrade payload")
		return
	}
	name := c.Param("upstream")
	if !h.adminGuard(c, "upstream_upgrade", name) {
		return
	}
	rec, err := h.Upstreams.Upgrade(c.Request.Context(), name, req, httpserver.Actor(c).Subject)
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	markSyncPending(c)
	httpserver.WriteJSON(c, http.StatusAccepted, rec)
}

func (h *Handler) upstreamHistory(c *gin.Context) {
	entries, err := h.Upstreams.History(c.Request.Context(), c.Param("upstream"))
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, map[string]any{"history": entries})
}

func (h *Handler) rollbackUpstream(c *gin.Context) {
	var req UpstreamRollbackRequest
	if err := c.ShouldBindWith(&req, httpserver.StrictJSON{}); err != nil || req.Version <= 0 {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "rollback requires a positive version")
		return
	}
	name := c.Param("upstream")
	if !h.adminGuard(c, "upstream_rollback", name) {
		return
	}
	rec, err := h.Upstreams.Rollback(c.Request.Context(), name, req, httpserver.Actor(c).Subject)
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	markSyncPending(c)
	httpserver.WriteJSON(c, http.StatusOK, rec)
}

func (h *Handler) upstreamError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, controlplane.ErrUpstreamNotFound), errors.Is(err, controlplane.ErrUpstreamHistoryNotFound):
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, err.Error())
	case errors.Is(err, controlplane.ErrUpstreamConflict), errors.Is(err, controlplane.ErrUpstreamStaticConflict):
		httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict, err.Error())
	case errors.Is(err, controlplane.ErrUpstreamInvalid), errors.Is(err, controlplane.ErrUpstreamEncryptionRequired):
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, err.Error())
	case errors.Is(err, controlplane.ErrUpstreamLimitReached):
		httpserver.Problem(c, http.StatusTooManyRequests, httpserver.CodeConflict, err.Error())
	case errors.Is(err, controlplane.ErrUpstreamDisabled):
		httpserver.Problem(c, http.StatusServiceUnavailable, httpserver.CodeUnavailable, err.Error())
	default:
		h.logger().Error("dynamic upstream operation failed", "error", err)
		httpserver.Problem(c, http.StatusInternalServerError, httpserver.CodeUnavailable, "upstream operation failed")
	}
}
