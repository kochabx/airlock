package ingress

import (
	"errors"
	"net/http"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
)

// Tool review: approvers accept or reject the downstream descriptors that
// exposure rules match. Only approved descriptors are exposed to agents.

func (h *HTTP) listExports(c *gin.Context) {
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
	writeJSON(c, http.StatusOK, gin.H{"reviews": reviews})
}

func (h *HTTP) exportAction(action string) gin.HandlerFunc {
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
			problem(c, http.StatusConflict, "review_changed", "the tool version or review state changed; refresh the review list")
		case errors.Is(err, broker.ErrReviewSaved):
			h.logger().Warn("tool review saved but not live yet", "error", err)
			writeJSON(c, http.StatusAccepted, gin.H{"review": review, "live": false})
		case err != nil:
			h.logger().Error("tool review failed", "error", err)
			problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		default:
			writeJSON(c, http.StatusOK, gin.H{"review": review, "live": true})
		}
	}
}

// approveExports approves a batch with one TOTP code; the audit log gets
// one intent per entry.
func (h *HTTP) approveExports(c *gin.Context) {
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
		writeJSON(c, http.StatusAccepted, gin.H{"approved": result.Approved, "failed": result.Failed, "live": false})
	case err != nil:
		h.logger().Error("bulk tool review failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
	default:
		writeJSON(c, http.StatusOK, gin.H{"approved": result.Approved, "failed": result.Failed, "live": true})
	}
}
