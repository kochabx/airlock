package ingress

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// These error codes are part of the HTTP response contract.
const (
	codeInvalidRequest     = "invalid_request"
	codeNotFound           = "not_found"
	codeInternalError      = "internal_error"
	codeConflict           = "conflict"
	codeAuditUnavailable   = "audit_unavailable"
	codeRateLimited        = "rate_limited"
	codeUnavailable        = "unavailable"
	codeForbidden          = "forbidden"
	codeUnauthorized       = "unauthorized"
	codeTOTPUnavailable    = "totp_unavailable"
	codeMethodNotAllowed   = "method_not_allowed"
	codeInvalidCredentials = "invalid_credentials"
	codeTOTPInvalid        = "totp_invalid"
)

func problem(c *gin.Context, status int, code, message string) {
	c.Abort()
	writeJSON(c, status, map[string]string{"error": code, "message": message})
}

func problemInternal(c *gin.Context) {
	problem(c, http.StatusInternalServerError, codeInternalError, "internal gateway error")
}

func problemAuditUnavailable(c *gin.Context) {
	problem(c, http.StatusServiceUnavailable, codeAuditUnavailable, "audit unavailable")
}

// problemTOTPInvalid answers a rejected TOTP code: 401 on console sign-in,
// 403 when an otherwise authorized reviewer sent a bad code.
func problemTOTPInvalid(c *gin.Context, status int) {
	problem(c, status, codeTOTPInvalid, "TOTP code missing, invalid or already used")
}

// problemTOTPUnavailable answers an enrollment the gateway cannot store.
func problemTOTPUnavailable(c *gin.Context) {
	problem(c, http.StatusServiceUnavailable, codeTOTPUnavailable,
		"TOTP enrollment is unavailable: the gateway has no secretKey configured")
}
