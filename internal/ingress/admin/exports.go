package admin

import (
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"errors"
	"net/http"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
)

// Tool review: approvers accept or reject the downstream descriptors that
// exposure rules match. Only approved descriptors are exposed to agents.

func (h *Handler) listExports(c *gin.Context) {
	var q ExportsQuery
	if err := c.ShouldBindQuery(&q); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "query parameters do not match the exports contract")
		return
	}
	reviews, err := h.Exports.ListExports(c.Request.Context(), q.State)
	if err != nil {
		h.logger().Error("list tool reviews failed", "error", err)
		httpserver.ProblemInternal(c)
		return
	}
	if reviews == nil {
		reviews = []controlplane.ToolReview{}
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{"reviews": reviews})
}

func (h *Handler) exportAction(action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var uri PlanURI
		if err := c.ShouldBindUri(&uri); err != nil {
			httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "tool review not found")
			return
		}
		var body ReviewActionRequest
		if err := c.ShouldBindWith(&body, httpserver.StrictJSON{Optional: true}); err != nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "request body does not match the "+action+" contract")
			return
		}
		reviewer := httpserver.Actor(c)
		ctx := c.Request.Context()
		decision := string(broker.DecisionAllow)
		if action == actionReject {
			decision = string(broker.DecisionDeny)
		}
		event := broker.AuditEvent{
			Time:      time.Now().UTC(),
			TraceID:   uuid.NewV7().String(),
			Principal: reviewer.Subject,
			Agent:     httpserver.PlaneReviewer,
			Tool:      action + "_tool_export",
			PlanID:    uri.ID,
			Decision:  decision,
			Reason:    body.Reason,
			Result:    broker.OutcomeReviewIntent,
		}
		if err := h.writeAudit(ctx, event); err != nil {
			httpserver.ProblemAuditUnavailable(c)
			return
		}
		var review controlplane.ToolReview
		var err error
		if action == actionApprove {
			review, err = h.Exports.ApproveExport(ctx, uri.ID, reviewer, body.TOTP)
		} else {
			review, err = h.Exports.RejectExport(ctx, uri.ID, reviewer)
		}
		if errors.Is(err, broker.ErrTOTPInvalid) {
			event.Decision, event.Result, event.Reason = string(broker.DecisionDeny), httpserver.AuditTOTPRejected, ""
			event.Time = time.Now().UTC()
			_ = h.writeAudit(ctx, event)
		}
		switch {
		case errors.Is(err, broker.ErrTOTPInvalid):
			httpserver.ProblemTOTPInvalid(c, http.StatusForbidden)
		case errors.Is(err, controlplane.ErrReviewNotFound):
			httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "tool review not found")
		case errors.Is(err, controlplane.ErrReviewConflict):
			httpserver.Problem(c, http.StatusConflict, "review_changed", "the tool version or review state changed; refresh the review list")
		case err != nil:
			h.logger().Error("tool review failed", "error", err)
			httpserver.ProblemInternal(c)
		default:
			markSyncPending(c)
			httpserver.WriteJSON(c, http.StatusAccepted, gin.H{"review": review, "live": false, "sync": controlplane.SyncPending})
		}
	}
}

// approveExports approves a batch with one TOTP code; the audit log gets
// one intent per entry.
func (h *Handler) approveExports(c *gin.Context) {
	var body BulkReviewRequest
	if err := c.ShouldBindWith(&body, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "request body does not match the bulk approve contract")
		return
	}
	reviewer := httpserver.Actor(c)
	ctx := c.Request.Context()
	events := make([]broker.AuditEvent, len(body.IDs))
	for i, id := range body.IDs {
		events[i] = broker.AuditEvent{
			Time:      time.Now().UTC(),
			TraceID:   uuid.NewV7().String(),
			Principal: reviewer.Subject,
			Agent:     httpserver.PlaneReviewer,
			Tool:      "approve_tool_export",
			PlanID:    id,
			Decision:  string(broker.DecisionAllow),
			Result:    broker.OutcomeReviewIntent,
		}
		if err := h.writeAudit(ctx, events[i]); err != nil {
			httpserver.ProblemAuditUnavailable(c)
			return
		}
	}
	result, err := h.Exports.ApproveExports(ctx, body.IDs, reviewer, body.TOTP)
	switch {
	case errors.Is(err, broker.ErrTOTPInvalid):
		event := events[0]
		event.Decision, event.Result, event.Time, event.PlanID = string(broker.DecisionDeny), httpserver.AuditTOTPRejected, time.Now().UTC(), ""
		_ = h.writeAudit(ctx, event)
		httpserver.ProblemTOTPInvalid(c, http.StatusForbidden)
	case err != nil:
		h.logger().Error("bulk tool review failed", "error", err)
		httpserver.ProblemInternal(c)
	default:
		markSyncPending(c)
		httpserver.WriteJSON(c, http.StatusAccepted, gin.H{"approved": result.Approved, "failed": result.Failed, "live": false, "sync": controlplane.SyncPending})
	}
}
