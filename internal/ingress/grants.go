package ingress

import (
	"encoding/json/v2"
	"errors"
	"net/http"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
)

// grantAudit records a JIT window action before it is applied; failing to
// record it refuses the action.
func (h *HTTP) grantAudit(c *gin.Context, actor broker.Principal, action, id, decision, result, reason string) bool {
	if err := h.writeGrantAudit(c, actor, action, id, decision, result, reason); err != nil {
		problem(c, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
		return false
	}
	return true
}

// writeGrantAudit records one JIT event without touching the response, for
// follow-up events written after the response status is already decided.
func (h *HTTP) writeGrantAudit(c *gin.Context, actor broker.Principal, action, id, decision, result, reason string) error {
	plane := planeReviewer
	if action == "request" || action == "withdraw" {
		plane = planeRequest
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
	return h.Audit.Write(c.Request.Context(), event)
}

func (h *HTTP) listGrants(c *gin.Context) {
	grants, err := h.Grants.ListGrants(c.Request.Context())
	h.writeGrants(c, grants, err)
}

func (h *HTTP) myGrants(c *gin.Context) {
	grants, err := h.Grants.MyGrants(c.Request.Context(), c.MustGet(principalCtxKeyName).(broker.Principal))
	h.writeGrants(c, grants, err)
}

func (h *HTTP) writeGrants(c *gin.Context, grants []broker.GrantView, err error) {
	if err != nil {
		h.logger().Error("list grants failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	if grants == nil {
		grants = []broker.GrantView{}
	}
	c.Header("Content-Type", "application/json")
	c.Status(http.StatusOK)
	_ = json.MarshalWrite(c.Writer, map[string]any{"grants": grants})
}

// grantOptions lists the environments, upstreams and namespaces the caller
// may request, so the console offers choices instead of free text.
func (h *HTTP) grantOptions(c *gin.Context) {
	opts, err := h.Grants.GrantOptions(c.Request.Context(), c.MustGet(principalCtxKeyName).(broker.Principal))
	if err != nil {
		grantProblem(c, err)
		return
	}
	writeJSON(c, http.StatusOK, opts)
}

func (h *HTTP) requestGrant(c *gin.Context) {
	var body GrantCreateRequest
	if err := c.ShouldBindWith(&body, strictJSON{}); err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "request body does not match the grant contract")
		return
	}
	requester := c.MustGet(principalCtxKeyName).(broker.Principal)
	if !h.grantAudit(c, requester, "request", "", string(broker.DecisionAllow), "grant_intent", body.Reason) {
		return
	}
	id, err := h.Grants.RequestGrant(
		c.Request.Context(),
		broker.GrantRequest{Environment: body.Environment, Namespaces: body.Namespaces,
			Upstreams: body.Upstreams, TTLSeconds: body.TTLSeconds, Reason: body.Reason},
		requester,
	)
	if err != nil {
		grantProblem(c, err)
		return
	}
	writeJSON(c, http.StatusCreated, gin.H{"id": id})
}

func (h *HTTP) grantAction(action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var uri PlanURI
		if err := c.ShouldBindUri(&uri); err != nil {
			problem(c, http.StatusNotFound, "not_found", "access window not found")
			return
		}
		var body GrantActionRequest
		if err := c.ShouldBindWith(&body, strictJSON{optional: true}); err != nil {
			problem(c, http.StatusBadRequest, "invalid_request", "request body does not match the grant contract")
			return
		}
		reviewer := c.MustGet(principalCtxKeyName).(broker.Principal)
		ctx := c.Request.Context()
		if !h.grantAudit(c, reviewer, action, uri.ID, string(broker.DecisionAllow), "grant_"+action+"_intent", "") {
			return
		}
		var err error
		switch action {
		case "approve":
			err = h.Grants.ApproveGrant(ctx, uri.ID, reviewer, body.TOTP)
		case "withdraw":
			err = h.Grants.WithdrawGrant(ctx, uri.ID, reviewer)
		default:
			err = h.Grants.RevokeGrant(ctx, uri.ID, reviewer)
		}
		if errors.Is(err, broker.ErrTOTPInvalid) {
			_ = h.writeGrantAudit(c, reviewer, action, uri.ID, string(broker.DecisionDeny), "totp_rejected", "")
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
		problemTOTPInvalid(c, http.StatusForbidden)
	case errors.Is(err, broker.ErrReviewDenied):
		problem(c, http.StatusForbidden, "forbidden", "reviewer may not take this action")
	case errors.Is(err, broker.ErrPlanNotFound):
		problem(c, http.StatusNotFound, "not_found", "access window not found")
	case errors.Is(err, broker.ErrPlanConflict):
		problem(c, http.StatusConflict, "conflict", err.Error())
	default:
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
	}
}
