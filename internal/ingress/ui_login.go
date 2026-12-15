package ingress

import (
	"bytes"
	"context"
	"encoding/base32"
	"errors"
	"net/http"
	"sync"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

// Request bodies of the sign-in steps.
type (
	SetupRequest struct {
		Token    string `json:"token" binding:"required,max=256"`
		Username string `json:"username" binding:"required,max=128"`
		Password string `json:"password" binding:"required,max=72"`
	}
	PasswordLoginRequest struct {
		Username string `json:"username" binding:"required,max=128"`
		Password string `json:"password" binding:"required,max=256"`
	}
	PasswordChangeRequest struct {
		// Current is required from a signed-in session, not after a
		// temporary password (the first factor was just checked).
		Current  string `json:"current" binding:"max=256"`
		Password string `json:"password" binding:"required,max=72"`
	}
	TOTPRequest struct {
		Code string `json:"code" binding:"required,max=16"`
	}
)

// loginLimiter slows password and TOTP guessing per client address and per
// username: a burst of loginBurst, then one attempt every loginEvery. With
// shared counters the budget is enforced across replicas as loginBurst
// attempts per loginWindow.
type loginLimiter struct {
	local buckets
	once  sync.Once
}

const (
	loginBurst  = 5
	loginEvery  = 12 * time.Second
	loginWindow = time.Minute
)

// allow spends one attempt from every key's budget.
func (l *loginLimiter) allow(ctx context.Context, shared broker.Counter, keys ...string) bool {
	if shared == nil {
		l.once.Do(func() { l.local.every, l.local.burst = rate.Every(loginEvery), loginBurst })
		return l.local.allow(keys...)
	}
	ok := true
	for _, key := range keys {
		n, err := shared.Incr(ctx, "login:"+key, loginWindow)
		ok = ok && err == nil && n <= loginBurst
	}
	return ok
}

// audit records a sign-in step; the password and code are never logged.
// A failed write refuses successful steps (callers check it).
func (a *UIAuth) audit(ctx context.Context, user, step string, decision broker.DecisionKind, result string) bool {
	if a.Audit == nil {
		return true
	}
	err := a.Audit.Write(ctx, broker.AuditEvent{
		Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: user, Agent: broker.AgentConsole,
		Tool: "console_" + step, Decision: string(decision), Result: result,
		ClientIP: broker.ClientIPFromContext(ctx),
	})
	if err != nil {
		a.logger().Error("console sign-in audit failed", "error", err)
		return false
	}
	return true
}

func bindJSON(c *gin.Context, body any) bool {
	if err := c.ShouldBindWith(body, strictJSON{}); err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "request body does not match the sign-in contract")
		return false
	}
	return true
}

// setup creates the first administrator with the one-time token from the
// gateway log, then continues as a pending session that enrolls TOTP.
func (a *UIAuth) setup(c *gin.Context) {
	ctx := c.Request.Context()
	need, err := a.Bootstrap.NeedsSetup(ctx)
	if err != nil || !need {
		problem(c, http.StatusNotFound, "not_found", "airlock is already initialized")
		return
	}
	var body SetupRequest
	if !bindJSON(c, &body) {
		return
	}
	if !a.limiter.allow(c.Request.Context(), a.SharedLimits, "setup:"+c.ClientIP()) {
		problem(c, http.StatusTooManyRequests, "rate_limited", "too many attempts; wait a minute")
		return
	}
	if ok, err := a.Bootstrap.CheckSetupToken(ctx, body.Token); err != nil || !ok {
		a.audit(ctx, body.Username, "setup", broker.DecisionDeny, "setup_token_rejected")
		problem(c, http.StatusForbidden, "setup_token_invalid", "setup token does not match the one in the gateway log")
		return
	}
	if !broker.ValidUsername(body.Username) || !passwordBytesOK(body.Password) {
		problem(c, http.StatusBadRequest, "invalid_request", "username or password does not meet the rules")
		return
	}
	if !a.audit(ctx, body.Username, "setup", broker.DecisionAllow, "setup_intent") {
		problem(c, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
		return
	}
	u, err := a.Bootstrap.Bootstrap(ctx, body.Username, body.Password)
	if errors.Is(err, broker.ErrSetupDone) {
		problem(c, http.StatusNotFound, "not_found", "airlock is already initialized")
		return
	}
	if err != nil {
		a.logger().Error("setup failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	a.logger().Info("first administrator created", "user", u.Username)
	if err := a.issue(c, u, methodPassword, stagePending, nil, time.Time{}); err != nil {
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	writeJSON(c, http.StatusOK, gin.H{"next": nextEnroll})
}

// password is the local first factor.
func (a *UIAuth) password(c *gin.Context) {
	var body PasswordLoginRequest
	if !bindJSON(c, &body) {
		return
	}
	ctx := c.Request.Context()
	if !a.limiter.allow(c.Request.Context(), a.SharedLimits, "ip:"+c.ClientIP(), "user:"+body.Username) {
		problem(c, http.StatusTooManyRequests, "rate_limited", "too many attempts; wait a minute")
		return
	}
	u, err := a.Accounts.CheckPassword(ctx, body.Username, body.Password)
	if errors.Is(err, broker.ErrBadCredentials) {
		a.audit(ctx, body.Username, "password", broker.DecisionDeny, "password_rejected")
		problem(c, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	if err != nil {
		a.logger().Error("password check failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	if !a.audit(ctx, u.Username, "password", broker.DecisionAllow, "first_factor_ok") {
		problem(c, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
		return
	}
	s := uiSession{Method: methodPassword}
	if err := a.issue(c, u, methodPassword, stagePending, nil, time.Time{}); err != nil {
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	writeJSON(c, http.StatusOK, gin.H{"next": next(s, u)})
}

// changePassword replaces a temporary password during sign-in, or the
// password of a signed-in local user (who must give the current one).
func (a *UIAuth) changePassword(c *gin.Context) {
	ctx := c.Request.Context()
	s, u, err := a.session(ctx, c.Request)
	if err != nil {
		problem(c, http.StatusUnauthorized, "unauthorized", "not signed in")
		return
	}
	var body PasswordChangeRequest
	if !bindJSON(c, &body) {
		return
	}
	if u.Source != broker.AccountLocal {
		problem(c, http.StatusConflict, "conflict", "SSO users change their password at the identity provider")
		return
	}
	switch {
	case s.Stage == stagePending && next(s, u) == nextPassword:
	case s.Stage == stageActive:
		if !a.limiter.allow(c.Request.Context(), a.SharedLimits, "user:"+u.Username) {
			problem(c, http.StatusTooManyRequests, "rate_limited", "too many attempts; wait a minute")
			return
		}
		if _, err := a.Accounts.CheckPassword(ctx, u.Username, body.Current); err != nil {
			a.audit(ctx, u.Username, "password_change", broker.DecisionDeny, "password_rejected")
			problem(c, http.StatusForbidden, "invalid_credentials", "current password is wrong")
			return
		}
	default:
		problem(c, http.StatusConflict, "conflict", "no password change is due")
		return
	}
	if !passwordBytesOK(body.Password) {
		problem(c, http.StatusBadRequest, "invalid_request", "the password needs 10 to 72 bytes")
		return
	}
	if body.Password == body.Current {
		problem(c, http.StatusBadRequest, "invalid_request", "choose a different password")
		return
	}
	if !a.audit(ctx, u.Username, "password_change", broker.DecisionAllow, "password_change_intent") {
		problem(c, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
		return
	}
	u, err = a.Accounts.SetPassword(ctx, u.Username, body.Password, false)
	if err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "password could not be changed")
		return
	}
	// The generation changed: other sessions end, this one continues.
	if err := a.issue(c, u, s.Method, s.Stage, nil, s.NotAfter); err != nil {
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	out := gin.H{}
	if s.Stage == stagePending {
		out["next"] = next(s, u)
	}
	writeJSON(c, http.StatusOK, out)
}

// enroll offers a new TOTP key to a pending session without one. The key
// is kept in the sealed session cookie until a code confirms it.
func (a *UIAuth) enroll(c *gin.Context) {
	s, u, err := a.session(c.Request.Context(), c.Request)
	if err != nil || s.Stage != stagePending || next(s, u) != nextEnroll {
		problem(c, http.StatusConflict, "conflict", "no TOTP enrollment is due")
		return
	}
	if a.NewTOTP == nil {
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	// Refuse before showing a key that could never be stored, so the user
	// does not burn a code on a doomed enrollment.
	if !a.Security.CanEnrollTOTP() {
		problemTOTPUnavailable(c)
		return
	}
	// A repeated request (a double-rendered page, a second tab, a reload)
	// gets the key this session was already offered, so the code the user's
	// app shows always matches the key that will be confirmed.
	offer, err := a.NewTOTP(u.Username, s.Enroll)
	if err != nil {
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	key := offer.Key
	if !bytes.Equal(key, s.Enroll) {
		if err := a.issue(c, u, s.Method, stagePending, key, s.NotAfter); err != nil {
			problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
			return
		}
	}
	writeJSON(c, http.StatusOK, gin.H{
		"secret": base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(key),
		"uri":    offer.URI, "qr": offer.QR, "account": u.Username,
	})
}

// verifyTOTP is the second factor: it confirms an enrollment or checks the
// enrolled key, then opens the signed-in session.
func (a *UIAuth) verifyTOTP(c *gin.Context) {
	ctx := c.Request.Context()
	s, u, err := a.session(ctx, c.Request)
	if err != nil || s.Stage != stagePending {
		problem(c, http.StatusUnauthorized, "unauthorized", "sign in with your password or SSO first")
		return
	}
	var body TOTPRequest
	if !bindJSON(c, &body) {
		return
	}
	if !a.limiter.allow(c.Request.Context(), a.SharedLimits, "totp:"+u.Username) {
		problem(c, http.StatusTooManyRequests, "rate_limited", "too many attempts; wait a minute")
		return
	}
	switch next(s, u) {
	case nextPassword:
		problem(c, http.StatusConflict, "conflict", "change the temporary password first")
		return
	case nextEnroll:
		if len(s.Enroll) == 0 {
			problem(c, http.StatusConflict, "conflict", "start the TOTP enrollment first")
			return
		}
		err = a.TOTP.VerifyKey(ctx, u.Username, s.Enroll, body.Code)
	default:
		err = a.TOTP.Verify(ctx, u.Username, body.Code)
	}
	if err != nil {
		a.audit(ctx, u.Username, "totp", broker.DecisionDeny, "totp_rejected")
		problemTOTPInvalid(c, http.StatusUnauthorized)
		return
	}
	result := "signed_in"
	if next(s, u) == nextEnroll {
		result = "totp_enrolled"
	}
	if !a.audit(ctx, u.Username, "totp", broker.DecisionAllow, result) {
		problem(c, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
		return
	}
	if result == "totp_enrolled" {
		if err := a.Security.EnrollTOTP(ctx, u.Username, s.Enroll); err != nil {
			if errors.Is(err, broker.ErrTOTPUnavailable) {
				problemTOTPUnavailable(c)
				return
			}
			problem(c, http.StatusConflict, "conflict", "TOTP could not be enrolled; sign in again")
			return
		}
	}
	if err := a.issue(c, u, s.Method, stageActive, nil, s.NotAfter); err != nil {
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	writeJSON(c, http.StatusOK, gin.H{"username": u.Username, "roles": u.Roles})
}

// maxPasswordBytes is bcrypt's input limit. The binding tag counts runes,
// so a multi-byte password could pass it and be truncated by bcrypt.
const maxPasswordBytes = 72

// passwordBytesOK checks a new password's length in UTF-8 bytes.
func passwordBytesOK(p string) bool {
	return len(p) >= broker.MinPassword && len(p) <= maxPasswordBytes
}
