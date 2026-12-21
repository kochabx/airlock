package console

import (
	"bytes"
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/httpserver"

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
	local httpserver.Buckets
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
		l.once.Do(func() { l.local.Every, l.local.Burst = rate.Every(loginEvery), loginBurst })
		return l.local.Allow(keys...)
	}
	for _, key := range keys {
		n, err := broker.IncrWindow(ctx, shared, "login:"+key, loginWindow)
		if err != nil || n > loginBurst {
			return false
		}
	}
	return true
}

// audit records a sign-in step; the password and code are never logged.
// A failed write refuses successful steps (callers check it).
func (a *UIAuth) audit(ctx context.Context, user, step string, decision broker.DecisionKind, result string) bool {
	if a.Audit == nil {
		return true
	}
	err := a.Audit.Write(ctx, broker.AuditEvent{
		Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: user, Agent: broker.AgentConsole,
		Tool: "console_" + step, Decision: decision, Result: result,
		ClientIP: broker.ClientIPFromContext(ctx),
	})
	if err != nil {
		a.logger().Error("console sign-in audit failed", "error", err)
		return false
	}
	return true
}

func bindJSON(c *gin.Context, body any) bool {
	if err := c.ShouldBindWith(body, httpserver.StrictJSON{}); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "request body does not match the sign-in contract")
		return false
	}
	return true
}

// setup creates the first administrator with the one-time token from the
// gateway log, then continues as a pending session that enrolls TOTP.
func (a *UIAuth) setup(c *gin.Context) {
	if a.Bootstrap == nil {
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "setup is unavailable")
		return
	}
	ctx := c.Request.Context()
	need, err := a.Bootstrap.NeedsSetup(ctx)
	if err != nil || !need {
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "airlock is already initialized")
		return
	}
	var body SetupRequest
	if !bindJSON(c, &body) {
		return
	}
	if !a.limiter.allow(c.Request.Context(), a.SharedLimits, "setup:"+c.ClientIP()) {
		httpserver.Problem(c, http.StatusTooManyRequests, httpserver.CodeRateLimited, "too many attempts; wait a minute")
		return
	}
	if ok, err := a.Bootstrap.CheckSetupToken(ctx, body.Token); err != nil || !ok {
		a.audit(ctx, body.Username, "setup", broker.DecisionDeny, "setup_token_rejected")
		httpserver.Problem(c, http.StatusForbidden, "setup_token_invalid", "setup token does not match the one in the gateway log")
		return
	}
	if !iam.ValidUsername(body.Username) || !passwordBytesOK(body.Password) {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "username or password does not meet the rules")
		return
	}
	if !a.audit(ctx, body.Username, "setup", broker.DecisionAllow, "setup_intent") {
		httpserver.ProblemAuditUnavailable(c)
		return
	}
	u, err := a.Bootstrap.Bootstrap(ctx, body.Username, body.Password)
	if errors.Is(err, iam.ErrSetupDone) {
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "airlock is already initialized")
		return
	}
	if err != nil {
		a.logger().Error("setup failed", "error", err)
		httpserver.ProblemInternal(c)
		return
	}
	a.logger().Info("first administrator created", "user", u.Username)
	if err := a.issue(c, u, methodPassword, stagePending, nil, time.Time{}); err != nil {
		httpserver.ProblemInternal(c)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{"next": nextEnroll})
}

// password is the local first factor.
func (a *UIAuth) password(c *gin.Context) {
	var body PasswordLoginRequest
	if !bindJSON(c, &body) {
		return
	}
	ctx := c.Request.Context()
	if !a.limiter.allow(c.Request.Context(), a.SharedLimits, "ip:"+c.ClientIP(), "user:"+body.Username) {
		httpserver.Problem(c, http.StatusTooManyRequests, httpserver.CodeRateLimited, "too many attempts; wait a minute")
		return
	}
	u, err := a.Accounts.CheckPassword(ctx, body.Username, body.Password)
	if errors.Is(err, iam.ErrBadCredentials) {
		a.audit(ctx, body.Username, methodPassword, broker.DecisionDeny, "password_rejected")
		httpserver.Problem(c, http.StatusUnauthorized, httpserver.CodeInvalidCredentials, "invalid username or password")
		return
	}
	if err != nil {
		a.logger().Error("password check failed", "error", err)
		httpserver.ProblemInternal(c)
		return
	}
	if !a.audit(ctx, u.Username, methodPassword, broker.DecisionAllow, auditFirstFactor) {
		httpserver.ProblemAuditUnavailable(c)
		return
	}
	s := uiSession{Method: methodPassword}
	if err := a.issue(c, u, methodPassword, stagePending, nil, time.Time{}); err != nil {
		httpserver.ProblemInternal(c)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{"next": next(s, u)})
}

// changePassword replaces a temporary password during sign-in, or the
// password of a signed-in local user (who must give the current one).
func (a *UIAuth) changePassword(c *gin.Context) {
	ctx := c.Request.Context()
	s, u, err := a.session(ctx, c.Request)
	if err != nil {
		httpserver.Problem(c, http.StatusUnauthorized, httpserver.CodeUnauthorized, "not signed in")
		return
	}
	var body PasswordChangeRequest
	if !bindJSON(c, &body) {
		return
	}
	if u.Source != iam.AccountLocal {
		httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict, "SSO users change their password at the identity provider")
		return
	}
	switch {
	case s.Stage == stagePending && next(s, u) == nextPassword:
	case s.Stage == stageActive:
		if !a.limiter.allow(c.Request.Context(), a.SharedLimits, "user:"+u.Username) {
			httpserver.Problem(c, http.StatusTooManyRequests, httpserver.CodeRateLimited, "too many attempts; wait a minute")
			return
		}
		if _, err := a.Accounts.CheckPassword(ctx, u.Username, body.Current); err != nil {
			a.audit(ctx, u.Username, "password_change", broker.DecisionDeny, "password_rejected")
			httpserver.Problem(c, http.StatusForbidden, httpserver.CodeInvalidCredentials, "current password is wrong")
			return
		}
	default:
		httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict, "no password change is due")
		return
	}
	if !passwordBytesOK(body.Password) {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest,
			fmt.Sprintf("the password needs %d to %d bytes", iam.MinPassword, iam.MaxPassword))
		return
	}
	if body.Current == "" {
		if _, err := a.Accounts.CheckPassword(ctx, u.Username, body.Password); err == nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "choose a different password")
			return
		} else if !errors.Is(err, iam.ErrBadCredentials) {
			httpserver.ProblemInternal(c)
			return
		}
	}
	if body.Password == body.Current {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "choose a different password")
		return
	}
	if !a.audit(ctx, u.Username, "password_change", broker.DecisionAllow, "password_change_intent") {
		httpserver.ProblemAuditUnavailable(c)
		return
	}
	u, err = a.Accounts.SetPassword(ctx, u.Username, body.Password, false)
	if err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "password could not be changed")
		return
	}
	// The generation changed: other sessions end, this one continues.
	if err := a.issue(c, u, s.Method, s.Stage, nil, s.NotAfter); err != nil {
		httpserver.ProblemInternal(c)
		return
	}
	out := gin.H{}
	if s.Stage == stagePending {
		out["next"] = next(s, u)
	}
	httpserver.WriteJSON(c, http.StatusOK, out)
}

// enroll offers a new TOTP key to a pending session without one. The key
// is kept in the sealed session cookie until a code confirms it.
func (a *UIAuth) enroll(c *gin.Context) {
	s, u, err := a.session(c.Request.Context(), c.Request)
	if err != nil || s.Stage != stagePending || next(s, u) != nextEnroll {
		httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict, "no TOTP enrollment is due")
		return
	}
	if a.NewTOTP == nil {
		httpserver.ProblemInternal(c)
		return
	}
	// Refuse before showing a key that could never be stored, so the user
	// does not burn a code on a doomed enrollment.
	if a.Security == nil || !a.Security.CanEnrollTOTP() {
		httpserver.ProblemTOTPUnavailable(c)
		return
	}
	// A repeated request (a double-rendered page, a second tab, a reload)
	// gets the key this session was already offered, so the code the user's
	// app shows always matches the key that will be confirmed.
	offer, err := a.NewTOTP(u.Username, s.Enroll)
	if err != nil {
		httpserver.ProblemInternal(c)
		return
	}
	key := offer.Key
	if !bytes.Equal(key, s.Enroll) {
		if err := a.issue(c, u, s.Method, stagePending, key, s.NotAfter); err != nil {
			httpserver.ProblemInternal(c)
			return
		}
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{
		"secret": base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(key),
		"uri":    offer.URI, "qr": offer.QR, "account": u.Username,
	})
}

// verifyTOTP is the second factor: it confirms an enrollment or checks the
// enrolled key, then opens the signed-in session.
func (a *UIAuth) verifyTOTP(c *gin.Context) {
	if a.TOTP == nil {
		httpserver.ProblemTOTPUnavailable(c)
		return
	}
	ctx := c.Request.Context()
	s, u, err := a.session(ctx, c.Request)
	if err != nil || s.Stage != stagePending {
		httpserver.Problem(c, http.StatusUnauthorized, httpserver.CodeUnauthorized, "sign in with your password or SSO first")
		return
	}
	var body TOTPRequest
	if !bindJSON(c, &body) {
		return
	}
	if !a.limiter.allow(c.Request.Context(), a.SharedLimits, "totp:"+u.Username) {
		httpserver.Problem(c, http.StatusTooManyRequests, httpserver.CodeRateLimited, "too many attempts; wait a minute")
		return
	}
	switch next(s, u) {
	case nextPassword:
		httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict, "change the temporary password first")
		return
	case nextEnroll:
		if a.Security == nil || !a.Security.CanEnrollTOTP() {
			httpserver.ProblemTOTPUnavailable(c)
			return
		}
		if len(s.Enroll) == 0 {
			httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict, "start the TOTP enrollment first")
			return
		}
		err = a.TOTP.VerifyKey(ctx, u.Username, s.Enroll, body.Code)
	default:
		err = a.TOTP.Verify(ctx, u.Username, body.Code)
	}
	if err != nil {
		a.audit(ctx, u.Username, nextTOTP, broker.DecisionDeny, httpserver.AuditTOTPRejected)
		httpserver.ProblemTOTPInvalid(c, http.StatusUnauthorized)
		return
	}
	result := "signed_in"
	if next(s, u) == nextEnroll {
		result = "totp_enrolled"
	}
	if result == "totp_enrolled" {
		if !a.audit(ctx, u.Username, nextTOTP, broker.DecisionAllow, "totp_enroll_intent") {
			httpserver.ProblemAuditUnavailable(c)
			return
		}
		if err := a.Security.EnrollTOTP(ctx, u.Username, s.Enroll); err != nil {
			if errors.Is(err, iam.ErrTOTPUnavailable) {
				httpserver.ProblemTOTPUnavailable(c)
				return
			}
			httpserver.Problem(c, http.StatusConflict, httpserver.CodeConflict, "TOTP could not be enrolled; sign in again")
			return
		}
	}
	if !a.audit(ctx, u.Username, nextTOTP, broker.DecisionAllow, result) {
		httpserver.ProblemAuditUnavailable(c)
		return
	}
	if err := a.issue(c, u, s.Method, stageActive, nil, s.NotAfter); err != nil {
		httpserver.ProblemInternal(c)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{"username": u.Username, "roles": u.Roles, "systemRoles": u.SystemRoles})
}

// passwordBytesOK checks a new password's length in UTF-8 bytes.
func passwordBytesOK(p string) bool {
	return len(p) >= iam.MinPassword && len(p) <= iam.MaxPassword
}
