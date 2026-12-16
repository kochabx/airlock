package ingress

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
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
	Enabled       bool                        `json:"enabled"`
	Version       int64                       `json:"version"`
	Upstream      jsontext.Value              `json:"upstream"`
	Rules         jsontext.Value              `json:"rules"`
	SecretAction  broker.UpstreamSecretAction `json:"secretAction"`
	Secrets       map[string]string           `json:"secrets,omitempty"`
	SecretDeletes []string                    `json:"secretDeletes,omitempty"`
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
	Capabilities(ctx context.Context) broker.UpstreamCapabilities
	List(ctx context.Context) ([]broker.UpstreamRecord, error)
	Get(ctx context.Context, name string) (broker.UpstreamRecord, error)
	Create(ctx context.Context, req UpstreamCreateRequest, actor string) (broker.UpstreamRecord, error)
	Update(ctx context.Context, name string, req UpstreamUpdateRequest, actor string) (broker.UpstreamRecord, error)
	Delete(ctx context.Context, name, actor string) error
	Probe(ctx context.Context, name string) (broker.UpstreamProbeResult, error)
	Upgrade(ctx context.Context, name string, req UpstreamUpgradeRequest, actor string) (broker.UpstreamRecord, error)
	History(ctx context.Context, name string) ([]broker.UpstreamHistoryEntry, error)
	Rollback(ctx context.Context, name string, req UpstreamRollbackRequest, actor string) (broker.UpstreamRecord, error)
}

func (h *HTTP) mountUpstreams(observe, admin *gin.RouterGroup) {
	if h.Upstreams == nil {
		return
	}
	observe.GET("/upstreams/capabilities", h.upstreamCapabilities)
	observe.GET("/upstreams", h.listUpstreams)
	observe.GET("/upstreams/:upstream", h.getUpstream)
	observe.GET("/upstreams/:upstream/history", h.upstreamHistory)

	admin.POST("/upstreams", limitBody(2<<20), h.createUpstream)
	admin.PUT("/upstreams/:upstream", limitBody(2<<20), h.updateUpstream)
	admin.DELETE("/upstreams/:upstream", h.deleteUpstream)
	admin.POST("/upstreams/:upstream/probe", h.probeUpstream)
	admin.POST("/upstreams/:upstream/upgrade", limitBody(maxSmallJSONBody), h.upgradeUpstream)
	admin.POST("/upstreams/:upstream/rollback", limitBody(maxSmallJSONBody), h.rollbackUpstream)
}

func (h *HTTP) upstreamCapabilities(c *gin.Context) {
	writeJSON(c, http.StatusOK, h.Upstreams.Capabilities(c.Request.Context()))
}

func (h *HTTP) listUpstreams(c *gin.Context) {
	list, err := h.Upstreams.List(c.Request.Context())
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	writeJSON(c, http.StatusOK, map[string]any{"upstreams": list})
}

func (h *HTTP) getUpstream(c *gin.Context) {
	rec, err := h.Upstreams.Get(c.Request.Context(), c.Param("upstream"))
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	writeJSON(c, http.StatusOK, rec)
}

func (h *HTTP) createUpstream(c *gin.Context) {
	var req UpstreamCreateRequest
	if err := c.ShouldBindWith(&req, strictJSON{}); err != nil {
		problem(c, http.StatusBadRequest, codeInvalidRequest, "invalid upstream payload")
		return
	}
	if !h.adminGuard(c, "upstream_create", req.Name) {
		return
	}
	rec, err := h.Upstreams.Create(c.Request.Context(), req, actor(c).Subject)
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	markSyncPending(c)
	writeJSON(c, http.StatusCreated, rec)
}

func (h *HTTP) updateUpstream(c *gin.Context) {
	var req UpstreamUpdateRequest
	if err := c.ShouldBindWith(&req, strictJSON{}); err != nil {
		problem(c, http.StatusBadRequest, codeInvalidRequest, "invalid upstream update payload")
		return
	}
	name := c.Param("upstream")
	if !h.adminGuard(c, "upstream_update", name) {
		return
	}
	rec, err := h.Upstreams.Update(c.Request.Context(), name, req, actor(c).Subject)
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	markSyncPending(c)
	writeJSON(c, http.StatusOK, rec)
}

func (h *HTTP) deleteUpstream(c *gin.Context) {
	name := c.Param("upstream")
	if !h.adminGuard(c, "upstream_delete", name) {
		return
	}
	if err := h.Upstreams.Delete(c.Request.Context(), name, actor(c).Subject); err != nil {
		h.upstreamError(c, err)
		return
	}
	markSyncPending(c)
	c.Status(http.StatusNoContent)
}

func (h *HTTP) probeUpstream(c *gin.Context) {
	res, err := h.Upstreams.Probe(c.Request.Context(), c.Param("upstream"))
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	writeJSON(c, http.StatusOK, res)
}

func (h *HTTP) upgradeUpstream(c *gin.Context) {
	var req UpstreamUpgradeRequest
	if err := c.ShouldBindWith(&req, strictJSON{optional: true}); err != nil {
		problem(c, http.StatusBadRequest, codeInvalidRequest, "invalid upgrade payload")
		return
	}
	name := c.Param("upstream")
	if !h.adminGuard(c, "upstream_upgrade", name) {
		return
	}
	rec, err := h.Upstreams.Upgrade(c.Request.Context(), name, req, actor(c).Subject)
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	markSyncPending(c)
	writeJSON(c, http.StatusAccepted, rec)
}

func (h *HTTP) upstreamHistory(c *gin.Context) {
	entries, err := h.Upstreams.History(c.Request.Context(), c.Param("upstream"))
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	writeJSON(c, http.StatusOK, map[string]any{"history": entries})
}

func (h *HTTP) rollbackUpstream(c *gin.Context) {
	var req UpstreamRollbackRequest
	if err := c.ShouldBindWith(&req, strictJSON{}); err != nil || req.Version <= 0 {
		problem(c, http.StatusBadRequest, codeInvalidRequest, "rollback requires a positive version")
		return
	}
	name := c.Param("upstream")
	if !h.adminGuard(c, "upstream_rollback", name) {
		return
	}
	rec, err := h.Upstreams.Rollback(c.Request.Context(), name, req, actor(c).Subject)
	if err != nil {
		h.upstreamError(c, err)
		return
	}
	markSyncPending(c)
	writeJSON(c, http.StatusOK, rec)
}

func (h *HTTP) upstreamError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, broker.ErrUpstreamNotFound), errors.Is(err, broker.ErrUpstreamHistoryNotFound):
		problem(c, http.StatusNotFound, codeNotFound, err.Error())
	case errors.Is(err, broker.ErrUpstreamConflict), errors.Is(err, broker.ErrUpstreamStaticConflict):
		problem(c, http.StatusConflict, codeConflict, err.Error())
	case errors.Is(err, broker.ErrUpstreamInvalid), errors.Is(err, broker.ErrUpstreamEncryptionRequired):
		problem(c, http.StatusBadRequest, codeInvalidRequest, err.Error())
	case errors.Is(err, broker.ErrUpstreamLimitReached):
		problem(c, http.StatusTooManyRequests, codeConflict, err.Error())
	case errors.Is(err, broker.ErrUpstreamDisabled):
		problem(c, http.StatusServiceUnavailable, codeUnavailable, err.Error())
	default:
		h.logger().Error("dynamic upstream operation failed", "error", err)
		problem(c, http.StatusInternalServerError, codeUnavailable, "upstream operation failed")
	}
}
