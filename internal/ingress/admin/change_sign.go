package admin

import (
	"encoding/json/v2"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
)

func (h *Handler) requireChangeSign(c *gin.Context, domain, action, target string, payload any, summary string) bool {
	if h.ChangeGuard == nil {
		return true
	}
	var rawBody []byte
	if payload != nil {
		var err error
		rawBody, err = json.Marshal(payload)
		if err != nil {
			h.logger().Error("marshal change payload", "domain", domain, "error", err)
			httpserver.ProblemInternal(c)
			return false
		}
	}
	ch, err := h.ChangeGuard.Authorize(
		c.Request.Context(),
		domain,
		action,
		target,
		httpserver.Actor(c).Subject,
		rawBody,
		summary,
		c.GetHeader(controlplane.HeaderSignature),
	)
	if err == nil {
		return true
	}
	switch {
	case errors.Is(err, controlplane.ErrSignatureRequired):
		httpserver.WriteJSON(c, http.StatusPreconditionRequired, gin.H{
			"error":     "signature_required",
			"message":   "this change requires a server-side signature",
			"domain":    ch.Domain,
			"changeId":  ch.ChangeID,
			"command":   ch.Command,
			"summary":   ch.Summary,
			"expiresAt": ch.ExpiresAt,
		})
	case errors.Is(err, controlplane.ErrSignatureInvalid):
		httpserver.Problem(c, http.StatusForbidden, "signature_invalid", err.Error())
	case errors.Is(err, controlplane.ErrSignatureUnavailable):
		httpserver.Problem(c, http.StatusServiceUnavailable, "signature_unavailable", "change signing is not configured on this server")
	default:
		h.logger().Error("change authorization failed", "domain", domain, "error", err)
		httpserver.ProblemInternal(c)
	}
	return false
}
