package ingress

import (
	"encoding/json/v2"
	"errors"
	"net/http"
	"time"
	"uuid"

	"airlock/internal/broker"
	"github.com/gin-gonic/gin"
)

// grantAudit records a JIT window action before it is applied; failing to
// record it refuses the action.
func (h HTTP) grantAudit(c *gin.Context, reviewer broker.Principal, action, id, decision, result, reason string) bool {
	event := broker.AuditEvent{Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: reviewer.Subject, Agent: "reviewer",
		Tool: "jit_" + action, JITGrant: id, Decision: decision, Reason: reason, Result: result}
	if err := h.Audit.Write(c.Request.Context(), event); err != nil {
		problem(c, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
		return false
	}
	return true
}

func (h HTTP) listGrants(c *gin.Context) {
	grants, err := h.Grants.ListGrants(c.Request.Context())
	if err != nil {
		h.logger().Error("list grants failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	if grants == nil {
		grants = []any{}
	}
	c.Header("Content-Type", "application/json")
	c.Status(http.StatusOK)
	_ = json.MarshalWrite(c.Writer, map[string]any{"grants": grants})
}

func (h HTTP) requestGrant(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8192)
	var body GrantCreateRequest
	if err := c.ShouldBindWith(&body, strictJSON{}); err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "request body does not match the grant contract")
		return
	}
	reviewer := c.MustGet(principalCtxKeyName).(broker.Principal)
	if !h.grantAudit(c, reviewer, "request", "", string(broker.DecisionAllow), "grant_intent", body.Reason) {
		return
	}
	id, err := h.Grants.RequestGrant(c.Request.Context(), broker.GrantRequest{Subject: body.Subject, Environment: body.Environment,
		Namespaces: body.Namespaces, Upstreams: body.Upstreams, TTLSeconds: body.TTLSeconds, Reason: body.Reason}, reviewer)
	if err != nil {
		grantProblem(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"id": id})
}

func (h HTTP) grantAction(action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var uri PlanURI
		if err := c.ShouldBindUri(&uri); err != nil {
			problem(c, http.StatusNotFound, "not_found", "access window not found")
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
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
		if action == "approve" {
			err = h.Grants.ApproveGrant(ctx, uri.ID, reviewer, body.TOTP)
		} else {
			err = h.Grants.RevokeGrant(ctx, uri.ID, reviewer)
		}
		if errors.Is(err, broker.ErrTOTPInvalid) {
			h.grantAudit(c, reviewer, action, uri.ID, string(broker.DecisionDeny), "totp_rejected", "")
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
		problem(c, http.StatusForbidden, "totp_invalid", "TOTP code missing, invalid or already used")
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
