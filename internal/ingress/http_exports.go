package ingress

import (
	"errors"
	"net/http"
	"time"
	"uuid"

	"airlock/internal/broker"
	"github.com/gin-gonic/gin"
)

// Tool review: approvers accept or reject the downstream descriptors that
// exposure rules match. Only approved descriptors are exposed to agents.

func (h HTTP) listExports(c *gin.Context) {
	var q ExportsQuery
	if err := c.ShouldBindQuery(&q); err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "query parameters do not match the exports contract")
		return
	}
	reviews, err := h.Exports.ListExports(c.Request.Context(), q.State)
	if err != nil {
		h.logger().Error("list tool reviews failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	if reviews == nil {
		reviews = []broker.ToolReview{}
	}
	c.JSON(http.StatusOK, gin.H{"reviews": reviews})
}

func (h HTTP) discoverExports(c *gin.Context) {
	found, err := h.Exports.DiscoverExports(c.Request.Context())
	if err != nil {
		h.logger().Error("tool discovery failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	c.JSON(http.StatusOK, found)
}

func (h HTTP) exportAction(action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var uri PlanURI
		if err := c.ShouldBindUri(&uri); err != nil {
			problem(c, http.StatusNotFound, "not_found", "tool review not found")
			return
		}
		var body ReviewActionRequest
		if err := c.ShouldBindWith(&body, strictJSON{optional: true}); err != nil {
			problem(c, http.StatusBadRequest, "invalid_request", "request body does not match the "+action+" contract")
			return
		}
		reviewer := actor(c)
		ctx := c.Request.Context()
		decision := string(broker.DecisionAllow)
		if action == "reject" {
			decision = string(broker.DecisionDeny)
		}
		event := broker.AuditEvent{
			Time:      time.Now().UTC(),
			TraceID:   uuid.NewV7().String(),
			Principal: reviewer.Subject,
			Agent:     planeReviewer,
			Tool:      action + "_tool_export",
			PlanID:    uri.ID,
			Decision:  decision,
			Reason:    body.Reason,
			Result:    broker.OutcomeReviewIntent,
		}
		if err := h.Audit.Write(ctx, event); err != nil {
			problem(c, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
			return
		}
		var review broker.ToolReview
		var err error
		if action == "approve" {
			review, err = h.Exports.ApproveExport(ctx, uri.ID, reviewer, body.TOTP)
		} else {
			review, err = h.Exports.RejectExport(ctx, uri.ID, reviewer)
		}
		if errors.Is(err, broker.ErrTOTPInvalid) {
			event.Decision, event.Result, event.Reason = string(broker.DecisionDeny), "totp_rejected", ""
			event.Time = time.Now().UTC()
			_ = h.Audit.Write(ctx, event)
		}
		switch {
		case errors.Is(err, broker.ErrTOTPInvalid):
			problemTOTPInvalid(c, http.StatusForbidden)
		case errors.Is(err, broker.ErrReviewNotFound):
			problem(c, http.StatusNotFound, "not_found", "tool review not found")
		case errors.Is(err, broker.ErrReviewConflict):
			problem(c, http.StatusConflict, "conflict", "tool review cannot take this decision in its current state")
		case errors.Is(err, broker.ErrReviewSaved):
			h.logger().Warn("tool review saved but not live yet", "error", err)
			c.JSON(http.StatusAccepted, gin.H{"review": review, "live": false})
		case err != nil:
			h.logger().Error("tool review failed", "error", err)
			problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		default:
			c.JSON(http.StatusOK, gin.H{"review": review, "live": true})
		}
	}
}

// approveExports approves a batch with one TOTP code; the audit log gets
// one intent per entry.
func (h HTTP) approveExports(c *gin.Context) {
	var body BulkReviewRequest
	if err := c.ShouldBindWith(&body, strictJSON{}); err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "request body does not match the bulk approve contract")
		return
	}
	reviewer := actor(c)
	ctx := c.Request.Context()
	events := make([]broker.AuditEvent, len(body.IDs))
	for i, id := range body.IDs {
		events[i] = broker.AuditEvent{
			Time:      time.Now().UTC(),
			TraceID:   uuid.NewV7().String(),
			Principal: reviewer.Subject,
			Agent:     planeReviewer,
			Tool:      "approve_tool_export",
			PlanID:    id,
			Decision:  string(broker.DecisionAllow),
			Result:    broker.OutcomeReviewIntent,
		}
		if err := h.Audit.Write(ctx, events[i]); err != nil {
			problem(c, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
			return
		}
	}
	result, err := h.Exports.ApproveExports(ctx, body.IDs, reviewer, body.TOTP)
	switch {
	case errors.Is(err, broker.ErrTOTPInvalid):
		event := events[0]
		event.Decision, event.Result, event.Time, event.PlanID = string(broker.DecisionDeny), "totp_rejected", time.Now().UTC(), ""
		_ = h.Audit.Write(ctx, event)
		problemTOTPInvalid(c, http.StatusForbidden)
	case errors.Is(err, broker.ErrReviewSaved):
		h.logger().Warn("tool reviews saved but not live yet", "error", err)
		c.JSON(http.StatusAccepted, gin.H{"approved": result.Approved, "failed": result.Failed, "live": false})
	case err != nil:
		h.logger().Error("bulk tool review failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
	default:
		c.JSON(http.StatusOK, gin.H{"approved": result.Approved, "failed": result.Failed, "live": true})
	}
}

// pruneExports deletes review records that no exposure rule matches.
func (h HTTP) pruneExports(c *gin.Context) {
	ctx := c.Request.Context()
	event := broker.AuditEvent{
		Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: actor(c).Subject,
		Agent: planeReviewer, Tool: "prune_tool_exports", Decision: string(broker.DecisionAllow), Result: broker.OutcomeReviewIntent,
	}
	if err := h.Audit.Write(ctx, event); err != nil {
		problem(c, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
		return
	}
	removed, err := h.Exports.PruneExports(ctx)
	if err != nil {
		h.logger().Error("prune tool reviews failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	c.JSON(http.StatusOK, gin.H{"removed": removed})
}

// exportSnapshot downloads the approved descriptors as a review snapshot,
// for `airlock exports snapshot import` in another environment.
func (h HTTP) exportSnapshot(c *gin.Context) {
	snapshot, err := h.Exports.ExportSnapshot(c.Request.Context())
	if err != nil {
		h.logger().Error("export review snapshot failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	c.Header("Content-Disposition", `attachment; filename="airlock-tool-reviews.json"`)
	c.JSON(http.StatusOK, snapshot)
}
