package ingress

import (
	"context"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"net/http"
	"sync"
	"time"
	"uuid"

	"airlock/internal/broker"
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

// loginLimiter slows password and TOTP guessing per client address and
// per username: a burst of 5, then one attempt every 12 seconds.
type loginLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rate.Limiter
	swept   time.Time
}

const (
	loginBurst      = 5
	loginEvery      = 12 * time.Second
	loginMaxBuckets = 10000
)

// allow spends one attempt from every key's bucket. Only buckets that have
// refilled completely are ever dropped, so flooding the table with fresh
// keys cannot reset the budget of a key under attack; when the table stays
// full, attempts for new keys are refused (fail closed).
func (l *loginLimiter) allow(keys ...string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.buckets == nil {
		l.buckets, l.swept = map[string]*rate.Limiter{}, now
	}
	if len(l.buckets)+len(keys) > loginMaxBuckets || now.Sub(l.swept) > time.Hour {
		for key, b := range l.buckets {
			if b.TokensAt(now) >= loginBurst {
				delete(l.buckets, key)
			}
		}
		l.swept = now
	}
	ok := true
	for _, key := range keys {
		b, found := l.buckets[key]
		if !found {
			if len(l.buckets) >= loginMaxBuckets {
				ok = false
				continue
			}
			b = rate.NewLimiter(rate.Every(loginEvery), loginBurst)
			l.buckets[key] = b
		}
		ok = b.AllowN(now, 1) && ok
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
		Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: user, Agent: "console",
		Tool: "console_" + step, Decision: string(decision), Result: result,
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

func (a *UIAuth) setupOpen() bool {
	a.setupMu.Lock()
	defer a.setupMu.Unlock()
	return a.SetupToken != "" && !a.setupOff
}

// setup creates the first administrator with the one-time token from the
// gateway log, then continues as a pending session that enrolls TOTP.
func (a *UIAuth) setup(c *gin.Context) {
	ctx := c.Request.Context()
	need, err := a.Accounts.NeedsSetup(ctx)
	if !a.setupOpen() || err != nil || !need {
		problem(c, http.StatusNotFound, "not_found", "airlock is already initialized")
		return
	}
	var body SetupRequest
	if !bindJSON(c, &body) {
		return
	}
	if !a.limiter.allow("setup:" + c.ClientIP()) {
		problem(c, http.StatusTooManyRequests, "rate_limited", "too many attempts; wait a minute")
		return
	}
	if subtle.ConstantTimeCompare([]byte(body.Token), []byte(a.SetupToken)) != 1 {
		a.audit(ctx, body.Username, "setup", broker.DecisionDeny, "setup_token_rejected")
		problem(c, http.StatusForbidden, "setup_token_invalid", "setup token does not match the one in the gateway log")
		return
	}
	if !broker.ValidUsername(body.Username) || len(body.Password) < broker.MinPassword {
		problem(c, http.StatusBadRequest, "invalid_request", "username or password does not meet the rules")
		return
	}
	if !a.audit(ctx, body.Username, "setup", broker.DecisionAllow, "setup_intent") {
		problem(c, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
		return
	}
	u, err := a.Accounts.Bootstrap(ctx, body.Username, body.Password)
	if errors.Is(err, broker.ErrSetupDone) {
		problem(c, http.StatusNotFound, "not_found", "airlock is already initialized")
		return
	}
	if err != nil {
		a.logger().Error("setup failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	a.setupMu.Lock()
	a.setupOff = true
	a.setupMu.Unlock()
	a.logger().Info("first administrator created", "user", u.Username)
	if err := a.issue(c, u, methodPassword, stagePending, nil); err != nil {
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	c.JSON(http.StatusOK, gin.H{"next": nextEnroll})
}

// password is the local first factor.
func (a *UIAuth) password(c *gin.Context) {
	var body PasswordLoginRequest
	if !bindJSON(c, &body) {
		return
	}
	ctx := c.Request.Context()
	if !a.limiter.allow("ip:"+c.ClientIP(), "user:"+body.Username) {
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
	if err := a.issue(c, u, methodPassword, stagePending, nil); err != nil {
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	c.JSON(http.StatusOK, gin.H{"next": next(s, u)})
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
		if !a.limiter.allow("user:" + u.Username) {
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
	if len(body.Password) < broker.MinPassword {
		problem(c, http.StatusBadRequest, "invalid_request", "the password needs at least 10 characters")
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
	if err := a.issue(c, u, s.Method, s.Stage, nil); err != nil {
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	out := gin.H{}
	if s.Stage == stagePending {
		out["next"] = next(s, u)
	}
	c.JSON(http.StatusOK, out)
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
	if !a.Accounts.CanEnrollTOTP() {
		problemTOTPUnavailable(c)
		return
	}
	offer, err := a.NewTOTP(u.Username)
	if err != nil {
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	key := offer.Key
	if err := a.issue(c, u, s.Method, stagePending, key); err != nil {
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	c.JSON(http.StatusOK, gin.H{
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
	if !a.limiter.allow("totp:" + u.Username) {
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
		if err := a.Accounts.EnrollTOTP(ctx, u.Username, s.Enroll); err != nil {
			if errors.Is(err, broker.ErrTOTPUnavailable) {
				problemTOTPUnavailable(c)
				return
			}
			problem(c, http.StatusConflict, "conflict", "TOTP could not be enrolled; sign in again")
			return
		}
	}
	if err := a.issue(c, u, s.Method, stageActive, nil); err != nil {
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	c.JSON(http.StatusOK, gin.H{"username": u.Username, "roles": u.Roles})
}
