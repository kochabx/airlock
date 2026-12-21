package console

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/httpserver"

	"github.com/gin-gonic/gin"
)

// Console sign-in. There are two first factors, a local password and httpserver.OIDC
// SSO, and every user then proves their TOTP code (enrolling it on first
// login). Only then does the console session open. The session is an
// AES-256-GCM encrypted HttpOnly cookie naming the user and their session
// generation; every request reloads the user, so disabling them, changing
// their password or resetting their TOTP ends existing sessions at once.

const (
	// UISessionCookie holds the encrypted session; UITransactionCookie the
	// short-lived SSO transaction (state, nonce, PKCE verifier).
	UISessionCookie     = "airlock_ui_session"
	UITransactionCookie = "airlock_ui_login"
	uiTransactionTTL    = 10 * time.Minute
	maxCookieBytes      = 4000
	// pendingTTL bounds the second-factor step; sessionTTL a signed-in session.
	pendingTTL = 10 * time.Minute
	sessionTTL = 8 * time.Hour
)

// Session stages and first-factor methods.
const (
	stagePending      = "pending"
	stageActive       = "active"
	methodPassword    = "password"
	methodSSO         = "sso"
	auditFirstFactor  = "first_factor_ok"
)

// Next steps a pending session reports to the console.
const (
	nextPassword = "change_password"
	nextEnroll   = "enroll_totp"
	nextTOTP     = "totp"
)

// TOTPChecker verifies codes with replay protection (approval.TOTP).
type TOTPChecker interface {
	Verify(ctx context.Context, subject, code string) error
	VerifyKey(ctx context.Context, subject string, key []byte, code string) error
}

// TOTPOffer is a TOTP key offered during enrollment.
type TOTPOffer struct {
	Key     []byte
	URI, QR string
}

// UIAuth is the console's sign-in. It is used only with --ui.
type UIAuth struct {
	Accounts  iam.AccountAuthenticator
	Bootstrap iam.AccountBootstrap
	Security  iam.AccountSecurity
	TOTP      TOTPChecker
	Audit     broker.AuditSink
	// SSO adds httpserver.OIDC sign-in (oidc.ui); nil offers the password only.
	SSO *SSO
	// SessionKey is the 32-byte AES-256-GCM key for the cookies.
	SessionKey []byte
	// NewTOTP offers a TOTP key to an enrolling user, with the otpauth://
	// URI and its QR code (a data: URI) authenticator apps scan: key when
	// given (the one already offered), else a new one.
	NewTOTP func(account string, key []byte) (TOTPOffer, error)
	// TrustedProxies may set X-Forwarded-Proto; nobody else can mark a
	// plain-HTTP request as secure.
	TrustedProxies httpserver.ProxyTrust
	// Now is the clock (tests).
	Now    func() time.Time
	Logger *slog.Logger
	// SharedLimits enforces sign-in budgets across replicas (nil: this
	// process only).
	SharedLimits broker.Counter

	once    sync.Once
	aead    cipher.AEAD
	aeadErr error
	limiter loginLimiter
}

type uiSession struct {
	User    string    `json:"u"`
	Gen     int64     `json:"g"`
	Stage   string    `json:"s"`
	Method  string    `json:"m"`
	Expires time.Time `json:"e"`
	// NotAfter caps the session at the SSO tokens' expiry (zero: no cap).
	NotAfter time.Time `json:"n,omitzero"`
	// Enroll is the TOTP key offered during enrollment, kept here (sealed)
	// until the user confirms a code with it.
	Enroll []byte `json:"k,omitempty"`
}

// ErrUISession means the session cookie is missing, tampered, expired or
// no longer matches the user.
var ErrUISession = errors.New("no valid console session")

func (a *UIAuth) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *UIAuth) logger() *slog.Logger {
	if a.Logger != nil {
		return a.Logger
	}
	return slog.New(slog.DiscardHandler)
}

func (a *UIAuth) cipher() (cipher.AEAD, error) {
	a.once.Do(func() {
		if len(a.SessionKey) != 32 {
			a.aeadErr = errors.New("console session key must be 32 bytes")
			return
		}
		block, err := aes.NewCipher(a.SessionKey)
		if err != nil {
			a.aeadErr = err
			return
		}
		a.aead, a.aeadErr = cipher.NewGCM(block)
	})
	return a.aead, a.aeadErr
}

// seal encrypts v; the cookie name is bound as associated data so one
// cookie cannot be replayed as the other.
func (a *UIAuth) seal(name string, v any) (string, error) {
	aead, err := a.cipher()
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, plain, []byte(name)))
	if len(sealed) > maxCookieBytes {
		return "", errors.New("console session does not fit in a cookie")
	}
	return sealed, nil
}

func (a *UIAuth) open(name, value string, v any) error {
	aead, err := a.cipher()
	if err != nil {
		return err
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) < aead.NonceSize() {
		return ErrUISession
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(name))
	if err != nil {
		return ErrUISession
	}
	if json.Unmarshal(plain, v) != nil {
		return ErrUISession
	}
	return nil
}

func (a *UIAuth) secure(r *http.Request) bool {
	return a.SSO != nil && strings.HasPrefix(a.SSO.RedirectURL, "https://") || a.TrustedProxies.HTTPS(r)
}

func (a *UIAuth) setCookie(c *gin.Context, name, value, path string, maxAge int, sameSite http.SameSite) {
	http.SetCookie(
		c.Writer,
		&http.Cookie{ //nolint:gosec // G124: Secure is set dynamically via a.secure(c.Request) for localhost dev
			Name:     name,
			Value:    value,
			Path:     path,
			MaxAge:   maxAge,
			HttpOnly: true,
			Secure:   a.secure(c.Request),
			SameSite: sameSite,
		},
	)
}

// issue writes a session cookie for u.
func (a *UIAuth) issue(c *gin.Context, u iam.Account, method, stage string, enroll []byte, notAfter time.Time) error {
	ttl := pendingTTL
	if stage == stageActive {
		ttl = sessionTTL
	}
	now := a.now()
	if !notAfter.IsZero() {
		ttl = min(ttl, notAfter.Sub(now))
		if ttl < time.Second {
			return errors.New("sign-in credentials already expired")
		}
	}
	s := uiSession{User: u.Username, Gen: u.Generation, Stage: stage, Method: method, Enroll: enroll,
		Expires: now.Add(ttl), NotAfter: notAfter}
	sealed, err := a.seal(UISessionCookie, s)
	if err != nil {
		return err
	}
	a.setCookie(c, UISessionCookie, sealed, "/", int(ttl.Seconds()), http.SameSiteStrictMode)
	return nil
}

func (a *UIAuth) clear(c *gin.Context) {
	a.setCookie(c, UISessionCookie, "", "/", -1, http.SameSiteStrictMode)
}

// session opens the cookie and reloads its user; the user must still be
// enabled and on the same session generation.
func (a *UIAuth) session(ctx context.Context, r *http.Request) (uiSession, iam.Account, error) {
	cookie, err := r.Cookie(UISessionCookie)
	if err != nil {
		return uiSession{}, iam.Account{}, ErrUISession
	}
	var s uiSession
	if err := a.open(UISessionCookie, cookie.Value, &s); err != nil {
		return uiSession{}, iam.Account{}, err
	}
	if !a.now().Before(s.Expires) || s.User == "" {
		return uiSession{}, iam.Account{}, ErrUISession
	}
	u, err := a.Accounts.Get(ctx, s.User)
	if err != nil || u.Kind != broker.AccountKindUser || u.Disabled || u.Generation != s.Gen {
		return uiSession{}, iam.Account{}, ErrUISession
	}
	return s, u, nil
}

// next is what a pending session still has to do.
func next(s uiSession, u iam.Account) string {
	switch {
	case s.Method == methodPassword && u.MustChangePassword:
		return nextPassword
	case !u.TOTPEnrolled:
		return nextEnroll
	default:
		return nextTOTP
	}
}

// PrincipalFromCookie authenticates an active console session.
func (a *UIAuth) PrincipalFromCookie(ctx context.Context, r *http.Request) (broker.Principal, error) {
	s, u, err := a.session(ctx, r)
	if err != nil || s.Stage != stageActive {
		return broker.Principal{}, ErrUISession
	}
	return u.Principal(broker.AgentConsole), nil
}

// methods tells the sign-in page what to offer.
func (a *UIAuth) methods(c *gin.Context) {
	setup := false
	if a.Bootstrap != nil {
		need, err := a.Bootstrap.NeedsSetup(c.Request.Context())
		setup = err == nil && need
	}
	httpserver.WriteJSON(c, http.StatusOK, gin.H{"password": true, "sso": a.SSO != nil, "setup": setup})
}

// me reports the session: who, which roles, and for a pending session the
// step still missing. It never returns secrets.
func (a *UIAuth) me(c *gin.Context) {
	s, u, err := a.session(c.Request.Context(), c.Request)
	if err != nil {
		httpserver.Problem(c, http.StatusUnauthorized, httpserver.CodeUnauthorized, "not signed in")
		return
	}
	out := gin.H{"username": u.Username, "subject": u.Username, "source": u.Source, "method": s.Method, "stage": s.Stage}
	if s.Stage == stageActive {
		out["roles"] = u.Roles
		out["systemRoles"] = u.SystemRoles
	} else {
		out["next"] = next(s, u)
	}
	httpserver.WriteJSON(c, http.StatusOK, out)
}

// logout ends the session server-side too: the cookie is stateless, so a
// copy of it would stay valid until expiry unless the generation moves on.
// This signs the user out of every browser.
func (a *UIAuth) logout(c *gin.Context) {
	if _, u, err := a.session(c.Request.Context(), c.Request); err == nil {
		if err := a.Accounts.EndSessions(c.Request.Context(), u.Username); err != nil {
			// The cookie is cleared either way, but copies elsewhere stay
			// valid: tell the user the sign-out did not reach the server.
			a.logger().Error("ending console sessions failed", "user", u.Username, "error", err)
			a.clear(c)
			httpserver.Problem(c, http.StatusServiceUnavailable, httpserver.CodeUnavailable,
				"signed out here, but other sessions could not be ended")
			return
		}
	}
	a.clear(c)
	c.Status(http.StatusNoContent)
}

// uiAuthRoutes are the console sign-in endpoints under /ui/auth/; sso
// routes exist only with oidc.ui.
// UIAuthRoute describes one /ui/auth/<action> endpoint for OpenAPI contract tests.
type UIAuthRoute struct {
	Method, Action string
}

// UIAuthRoutes lists the HTTP methods and actions mounted under /ui/auth/.
func UIAuthRoutes() []UIAuthRoute {
	out := make([]UIAuthRoute, len(uiAuthRoutes))
	for i, r := range uiAuthRoutes {
		out[i] = UIAuthRoute{Method: r.method, Action: r.action}
	}
	return out
}

var uiAuthRoutes = []struct {
	method, action string
	sso            bool
	handle         func(*UIAuth, *gin.Context)
}{
	{http.MethodGet, "methods", false, (*UIAuth).methods},
	{http.MethodGet, "me", false, (*UIAuth).me},
	{http.MethodPost, "logout", false, (*UIAuth).logout},
	{http.MethodPost, "setup", false, (*UIAuth).setup},
	{http.MethodPost, "password", false, (*UIAuth).password},
	{http.MethodPost, "password/change", false, (*UIAuth).changePassword},
	{http.MethodPost, "totp/enroll", false, (*UIAuth).enroll},
	{http.MethodPost, "totp", false, (*UIAuth).verifyTOTP},
	{http.MethodGet, "login", true, (*UIAuth).login},
	{http.MethodGet, "callback", true, (*UIAuth).callback},
}

// authTable is /ui/auth/* resolved at mount: Gin cannot register these
// next to the /ui/*file catch-all, so the catch-all dispatches here.
type authTable struct {
	auth     *UIAuth
	handlers map[[2]string]gin.HandlerFunc // {method, action}
	// actions maps each action to whether it needs SSO (checked per
	// request: SSO can be switched off on a live server).
	actions map[string]bool
}

// routes builds the table; without console auth it is empty (404).
func (a *UIAuth) routes() authTable {
	t := authTable{auth: a, handlers: map[[2]string]gin.HandlerFunc{}, actions: map[string]bool{}}
	if a == nil {
		return t
	}
	for _, r := range uiAuthRoutes {
		handle := r.handle
		t.handlers[[2]string{r.method, r.action}] = func(c *gin.Context) { handle(a, c) }
		t.actions[r.action] = r.sso
	}
	return t
}

// serve dispatches /ui/auth/*; it returns false for other paths.
func (t authTable) serve(c *gin.Context, name string) bool {
	action, ok := strings.CutPrefix(name, "auth/")
	if !ok {
		return false
	}
	c.Header("Cache-Control", "no-store")
	sso, known := t.actions[action]
	if !known || sso && t.auth.SSO == nil {
		httpserver.SetRouteLabel(c, "/ui/auth/*")
		httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "not found")
		return true
	}
	httpserver.SetRouteLabel(c, "/ui/auth/"+action)
	if h, ok := t.handlers[[2]string{c.Request.Method, action}]; ok {
		h(c)
		return true
	}
	httpserver.Problem(c, http.StatusMethodNotAllowed, httpserver.CodeMethodNotAllowed, "method not allowed")
	return true
}

// NewSetupToken is a random one-time token for the first-run setup.
func NewSetupToken() string { return httpserver.RandomToken() }
