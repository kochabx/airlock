package admin

import (
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"errors"
	"net/http"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
)

// grantAudit records a JIT window action before it is applied; failing to
// record it refuses the action.
func (h *Handler) grantAudit(c *gin.Context, actor broker.Principal, action, id, decision, result, reason string) bool {
	if err := h.writeGrantAudit(c, actor, action, id, decision, result, reason); err != nil {
		httpserver.ProblemAuditUnavailable(c)
		return false
	}
	return true
}

// writeGrantAudit records one JIT event without touching the response, for
// follow-up events written after the response status is already decided.
func (h *Handler) writeGrantAudit(c *gin.Context, actor broker.Principal, action, id, decision, result, reason string) error {
	plane := httpserver.PlaneReviewer
	if action == "request" || action == actionWithdraw {
		plane = httpserver.PlaneRequest
	}
	event := broker.AuditEvent{
		Time:      time.Now().UTC(),
		TraceID:   uuid.NewV7().String(),
		Principal: actor.Subject,
		Agent:     plane,
		Tool:      "jit_" + action,
		JITGrant:  id,
		Decision:  decision,
		Reason:    reason,
		Result:    result,
	}
	return h.writeAudit(c.Request.Context(), event)
}

func (h *Handler) listGrants(c *gin.Context) {
	grants, err := h.Grants.ListGrants(c.Request.Context())
	h.writeGrants(c, grants, err)
}

func (h *Handler) myGrants(c *gin.Context) {
	grants, err := h.Grants.MyGrants(c.Request.Context(), httpserver.Actor(c))
	h.writeGrants(c, grants, err)
}

func (h *Handler) writeGrants(c *gin.Context, grants []broker.GrantView, err error) {
	if err != nil {
		h.logger().Error("list grants failed", "error", err)
		httpserver.ProblemInternal(c)
		return
	}
	if grants == nil {
		grants = []broker.GrantView{}
	}
	httpserver.WriteJSON(c, http.StatusOK, map[string]any{"grants": grants})
}

// grantOptions lists the environments, upstreams and namespaces the caller
// may request, so the console offers choices instead of free text.
func (h *Handler) grantOptions(c *gin.Context) {
	opts, err := h.Grants.GrantOptions(c.Request.Context(), httpserver.Actor(c))
	if err != nil {
		grantProblem(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, opts)
}

func (h *Handler) requestGrant(c *gin.Context) {
	var body GrantCreateRequest
	if err := c.ShouldBindWith(&body, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "request body does not match the grant contract")
		return
	}
	requester := httpserver.Actor(c)
	if !h.grantAudit(c, requester, "request", "", string(broker.DecisionAllow), "grant_intent", body.Reason) {
		return
	}
	id, err := h.Grants.RequestGrant(
		c.Request.Context(),
		broker.GrantRequest{Environment: body.Environment, Scopes: body.Scopes,
			Upstreams: body.Upstreams, TTLSeconds: body.TTLSeconds, Reason: body.Reason},
		requester,
	)
	if err != nil {
		grantProblem(c, err)
		return
	}
	httpserver.WriteJSON(c, http.StatusCreated, gin.H{"id": id})
}

func (h *Handler) grantAction(action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var uri PlanURI
		if err := c.ShouldBindUri(&uri); err != nil {
			httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "access window not found")
			return
		}
		var body GrantActionRequest
		if err := c.ShouldBindWith(&body, httpserver.StrictJSON{Optional: true}); err != nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "request body does not match the grant contract")
			return
		}
		reviewer := httpserver.Actor(c)
		ctx := c.Request.Context()
		if !h.grantAudit(c, reviewer, action, uri.ID, string(broker.DecisionAllow), "grant_"+action+"_intent", "") {
			return
		}
		var err error
		switch action {
		case actionApprove:
			err = h.Grants.ApproveGrant(ctx, uri.ID, reviewer, body.TOTP)
		case actionWithdraw:
			err = h.Grants.WithdrawGrant(ctx, uri.ID, reviewer)
		default:
			err = h.Grants.RevokeGrant(ctx, uri.ID, reviewer)
		}
		if errors.Is(err, broker.ErrTOTPInvalid) {
			_ = h.writeGrantAudit(c, reviewer, action, uri.ID, string(broker.DecisionDeny), httpserver.AuditTOTPRejected, "")
		}
		if err != nil {
			grantProblem(c, err)
			return
		}
		c.Status(http.StatusNoContent)
	}
}

func grantProblem(c *gin.Context, err error) {
	switch {
	case errors.Is(err, broker.ErrTOTPInvalid):
		httpserver.ProblemTOTPInvalid(c, http.StatusForbidden)
	case errors.Is(err, broker.ErrReviewDenied):
		httpserver.Problem(c, http.StatusForbidden, httpserver.CodeForbidden, "reviewer may not take this action")
	case errors.Is(err, broker.ErrPlanNotFound):
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "access window not found")
	case errors.Is(err, broker.ErrPlanConflict):
		httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict, err.Error())
	default:
		httpserver.ProblemInternal(c)
	}
}
