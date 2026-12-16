package admin

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
)

func (h *Handler) listPlans(c *gin.Context) {
	var query ListPlansQuery
	if err := c.ShouldBindQuery(&query); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "query parameters do not match the list contract")
		return
	}
	limit := 0
	if query.Limit != nil {
		limit = *query.Limit
	}
	plans, err := h.Plans.List(
		c.Request.Context(),
		broker.PlanQuery{State: query.State, Owner: query.Owner, Tool: query.Tool, Limit: limit, Reviewer: httpserver.Actor(c)},
	)
	if err != nil {
		h.logger().Error("list plans failed", "error", err)
		httpserver.ProblemInternal(c)
		return
	}
	if plans == nil {
		plans = []broker.PlanView{}
	}
	httpserver.WriteJSON(c, http.StatusOK, map[string]any{"plans": plans})
}

func (h *Handler) viewPlan(c *gin.Context) {
	var uri PlanURI
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "plan not found")
		return
	}
	plan, err := h.Plans.View(c.Request.Context(), uri.ID, httpserver.Actor(c))
	if err != nil {
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "plan not found")
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, plan)
}

func (h *Handler) review(action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var uri PlanURI
		if err := c.ShouldBindUri(&uri); err != nil {
			httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "plan not found")
			return
		}
		var reason, state, executionID, totp string
		var err error
		switch action {
		case actionBreakGlass:
			var body BreakGlassRequest
			err = c.ShouldBindWith(&body, httpserver.StrictJSON{})
			reason, totp = body.Reason, body.TOTP
		case actionResolve:
			var body ResolveRequest
			err = c.ShouldBindWith(&body, httpserver.StrictJSON{})
			state, executionID = body.State, body.ExecutionID
		default:
			var body ReviewActionRequest
			err = c.ShouldBindWith(&body, httpserver.StrictJSON{Optional: true})
			reason, totp = body.Reason, body.TOTP
		}
		if err != nil {
			httpserver.Problem(
				c,
				http.StatusBadRequest,
				httpserver.CodeInvalidRequest,
				"request body does not match the "+strings.ReplaceAll(action, "_", "-")+" contract",
			)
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
			Tool:      action + "_plan",
			PlanID:    uri.ID,
			Decision:  decision,
			Reason:    reason,
			Result:    broker.OutcomeReviewIntent,
		}
		if err := h.writeAudit(ctx, event); err != nil {
			httpserver.ProblemAuditUnavailable(c)
			return
		}
		switch action {
		case actionApprove:
			err = h.Plans.Approve(ctx, uri.ID, reviewer, totp)
		case actionReject:
			err = h.Plans.Reject(ctx, uri.ID, reviewer)
		case actionBreakGlass:
			err = h.Plans.BreakGlass(ctx, uri.ID, reviewer, reason, totp)
		case actionResolve:
			err = h.Plans.Resolve(ctx, uri.ID, reviewer, state, executionID)
		}
		if errors.Is(err, broker.ErrTOTPInvalid) {
			event.Decision, event.Result, event.Reason = string(broker.DecisionDeny), httpserver.AuditTOTPRejected, ""
			event.Time = time.Now().UTC()
			_ = h.writeAudit(ctx, event)
		}
		switch {
		case errors.Is(err, broker.ErrTOTPInvalid):
			httpserver.ProblemTOTPInvalid(c, http.StatusForbidden)
		case errors.Is(err, broker.ErrPlanNotFound):
			httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "plan not found")
		case errors.Is(err, broker.ErrReviewDenied):
			httpserver.Problem(c, http.StatusForbidden, httpserver.CodeForbidden, "reviewer may not take this action")
		case errors.Is(err, broker.ErrPlanConflict):
			httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict, "plan cannot be reviewed in its current state")
		case err != nil:
			h.logger().Error("plan review failed", "plan_id", uri.ID, "action", action, "error", err)
			httpserver.Problem(c, http.StatusInternalServerError, httpserver.CodeInternalError, "the review could not be recorded")
		default:
			c.Status(http.StatusNoContent)
		}
	}
}
