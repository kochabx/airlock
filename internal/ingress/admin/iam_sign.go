package admin

import (
	"encoding/json/v2"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
)

func (h *Handler) requireIAMSign(c *gin.Context, action, target string, payload any, summary string) bool {
	if h.IAMGuard == nil {
		return true
	}
	var rawBody []byte
	if payload != nil {
		var err error
		rawBody, err = json.Marshal(payload)
		if err != nil {
			h.logger().Error("marshal IAM change payload", "error", err)
			httpserver.ProblemInternal(c)
			return false
		}
	}
	ch, err := h.IAMGuard.Authorize(
		c.Request.Context(),
		action,
		target,
		httpserver.Actor(c).Subject,
		rawBody,
		summary,
		c.GetHeader(iam.HeaderIAMSignature),
	)
	if err == nil {
		return true
	}
	switch {
	case errors.Is(err, iam.ErrSignatureRequired):
		httpserver.WriteJSON(c, http.StatusPreconditionRequired, gin.H{
			"error":     "iam_signature_required",
			"message":   "this IAM change requires a server-side signature",
			"changeId":  ch.ChangeID,
			"command":   ch.Command,
			"summary":   ch.Summary,
			"expiresAt": ch.ExpiresAt,
		})
	case errors.Is(err, iam.ErrSignatureInvalid):
		httpserver.Problem(c, http.StatusForbidden, "iam_signature_invalid", err.Error())
	case errors.Is(err, iam.ErrSignatureUnavailable):
		httpserver.Problem(c, http.StatusServiceUnavailable, "iam_signature_unavailable", "IAM signing is not configured on this server")
	default:
		h.logger().Error("IAM change authorization failed", "error", err)
		httpserver.ProblemInternal(c)
	}
	return false
}
