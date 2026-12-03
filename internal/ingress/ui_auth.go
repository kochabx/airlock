package ingress

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"airlock/internal/broker"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// Backend-for-frontend SSO for the --ui console. The browser never sees a
// token: airlock runs the Authorization Code + PKCE flow, verifies the
// tokens itself and keeps the access token in an AES-256-GCM encrypted
// HttpOnly cookie. Every API request with that cookie is authenticated by
// the same reviewer/admin chains (OIDC signature, expiry, roles) as a
// bearer token, so the cookie never grants more than the token would.

const (
	// UISessionCookie holds the encrypted session; UITransactionCookie the
	// short-lived login transaction (state, nonce, PKCE verifier).
	UISessionCookie     = "airlock_ui_session"
	UITransactionCookie = "airlock_ui_login"
	uiTransactionTTL    = 10 * time.Minute
	maxCookieBytes      = 4000
)

// UIAuth configures console SSO. It is used only with --ui and a client ID.
type UIAuth struct {
	OIDC         *OIDC
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
	// SessionKey is the 32-byte AES-256-GCM key for both cookies.
	SessionKey []byte
	// Now is the clock (tests).
	Now func() time.Time

	once     sync.Once
	aead     cipher.AEAD
	aeadErr  error
	mu       sync.Mutex
	metadata *providerMetadata
	fetched  time.Time
}

type providerMetadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
}

type uiTransaction struct {
	State    string    `json:"s"`
	Nonce    string    `json:"n"`
	Verifier string    `json:"v"`
	Expires  time.Time `json:"e"`
}

type uiSession struct {
	AccessToken string    `json:"t"`
	Expires     time.Time `json:"e"`
}

// ErrUISession means the session cookie is missing, tampered or expired.
var ErrUISession = errors.New("no valid console session")

func (a *UIAuth) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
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
		return "", errors.New("console session does not fit in a cookie; use shorter access tokens")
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

// SessionToken returns the access token of a valid session cookie.
func (a *UIAuth) SessionToken(r *http.Request) (string, error) {
	cookie, err := r.Cookie(UISessionCookie)
	if err != nil {
		return "", ErrUISession
	}
	var s uiSession
	if err := a.open(UISessionCookie, cookie.Value, &s); err != nil {
		return "", err
	}
	if !a.now().Before(s.Expires) || s.AccessToken == "" {
		return "", ErrUISession
	}
	return s.AccessToken, nil
}

func (a *UIAuth) provider(ctx context.Context) (*providerMetadata, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.metadata != nil && time.Since(a.fetched) < time.Hour {
		return a.metadata, nil
	}
	issuer := strings.TrimSuffix(a.OIDC.Issuer, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.OIDC.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC discovery: %s", resp.Status)
	}
	var m providerMetadata
	if err := json.UnmarshalRead(io.LimitReader(resp.Body, 1<<20), &m); err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	if strings.TrimSuffix(m.Issuer, "/") != issuer {
		return nil, errors.New("OIDC discovery issuer does not match oidc.issuer")
	}
	for _, endpoint := range []string{m.AuthorizationEndpoint, m.TokenEndpoint} {
		if u, err := url.Parse(endpoint); err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, errors.New("OIDC discovery endpoints must be https")
		}
	}
	a.metadata, a.fetched = &m, time.Now()
	return a.metadata, nil
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (a *UIAuth) secure(r *http.Request) bool {
	return r.TLS != nil || strings.HasPrefix(a.RedirectURL, "https://")
}

func (a *UIAuth) setCookie(c *gin.Context, name, value, path string, maxAge int, sameSite http.SameSite) {
	http.SetCookie(c.Writer, &http.Cookie{Name: name, Value: value, Path: path, MaxAge: maxAge, HttpOnly: true, Secure: a.secure(c.Request), SameSite: sameSite})
}

// login starts the flow: PKCE S256, state and nonce in a short-lived
// encrypted cookie, then a redirect to the IdP.
func (a *UIAuth) login(c *gin.Context) {
	m, err := a.provider(c.Request.Context())
	if err != nil {
		problem(c, http.StatusBadGateway, "sso_unavailable", "identity provider unavailable")
		return
	}
	tx := uiTransaction{State: randomToken(), Nonce: randomToken(), Verifier: randomToken() + randomToken(), Expires: a.now().Add(uiTransactionTTL)}
	sealed, err := a.seal(UITransactionCookie, tx)
	if err != nil {
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	// Lax: the IdP's redirect back is a cross-site top-level navigation.
	a.setCookie(c, UITransactionCookie, sealed, "/ui/auth/", int(uiTransactionTTL.Seconds()), http.SameSiteLaxMode)
	challenge := sha256.Sum256([]byte(tx.Verifier))
	scopes := a.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile"}
	} else if !strings.Contains(" "+strings.Join(scopes, " ")+" ", " openid ") {
		scopes = append([]string{"openid"}, scopes...)
	}
	query := url.Values{
		"response_type": {"code"}, "client_id": {a.ClientID}, "redirect_uri": {a.RedirectURL},
		"scope": {strings.Join(scopes, " ")}, "state": {tx.State}, "nonce": {tx.Nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}
	target, _ := url.Parse(m.AuthorizationEndpoint)
	existing := target.Query()
	maps.Copy(existing, query)
	target.RawQuery = existing.Encode()
	c.Header("Cache-Control", "no-store")
	c.Redirect(http.StatusFound, target.String())
}

// callback finishes the flow: it checks state, redeems the code with the
// PKCE verifier, verifies the ID token's nonce and the access token, and
// issues the session cookie (never longer than the token's exp).
func (a *UIAuth) callback(c *gin.Context) {
	fail := func(reason string) {
		a.setCookie(c, UITransactionCookie, "", "/ui/auth/", -1, http.SameSiteLaxMode)
		problem(c, http.StatusUnauthorized, "sso_failed", reason)
	}
	cookie, err := c.Request.Cookie(UITransactionCookie)
	if err != nil {
		fail("login transaction missing; start again from /ui/auth/login")
		return
	}
	var tx uiTransaction
	if a.open(UITransactionCookie, cookie.Value, &tx) != nil || !a.now().Before(tx.Expires) {
		fail("login transaction invalid or expired")
		return
	}
	query := c.Request.URL.Query()
	if subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(tx.State)) != 1 {
		fail("state mismatch")
		return
	}
	if query.Get("error") != "" || query.Get("code") == "" {
		fail("identity provider did not return a code")
		return
	}
	ctx := c.Request.Context()
	m, err := a.provider(ctx)
	if err != nil {
		fail("identity provider unavailable")
		return
	}
	tokens, err := a.redeem(ctx, m, query.Get("code"), tx.Verifier)
	if err != nil {
		fail("code exchange failed")
		return
	}
	if err := a.checkIDToken(ctx, tokens.IDToken, tx.Nonce); err != nil {
		fail("ID token rejected")
		return
	}
	if _, err := a.OIDC.Authenticate(ctx, tokens.AccessToken, nil); err != nil {
		fail("access token rejected; it must be a JWT for oidc.audience")
		return
	}
	expires, err := tokenExpiry(tokens.AccessToken)
	if err != nil || !a.now().Before(expires) {
		fail("access token has no usable expiry")
		return
	}
	sealed, err := a.seal(UISessionCookie, uiSession{AccessToken: tokens.AccessToken, Expires: expires})
	if err != nil {
		fail("session could not be issued")
		return
	}
	a.setCookie(c, UITransactionCookie, "", "/ui/auth/", -1, http.SameSiteLaxMode)
	a.setCookie(c, UISessionCookie, sealed, "/", max(1, int(expires.Sub(a.now()).Seconds())), http.SameSiteStrictMode)
	c.Header("Cache-Control", "no-store")
	c.Redirect(http.StatusFound, "/ui/")
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
}

func (a *UIAuth) redeem(ctx context.Context, m *providerMetadata, code, verifier string) (tokenResponse, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {a.RedirectURL}, "code_verifier": {verifier}, "client_id": {a.ClientID}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResponse{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if a.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(a.ClientID), url.QueryEscape(a.ClientSecret))
	}
	client := *a.OIDC.client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return tokenResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return tokenResponse{}, fmt.Errorf("token endpoint: %s", resp.Status)
	}
	var out tokenResponse
	if err := json.UnmarshalRead(io.LimitReader(resp.Body, 1<<20), &out); err != nil {
		return tokenResponse{}, err
	}
	if out.AccessToken == "" || out.IDToken == "" || !strings.EqualFold(out.TokenType, "bearer") {
		return tokenResponse{}, errors.New("token endpoint returned no bearer access token and ID token")
	}
	return out, nil
}

// checkIDToken verifies the ID token's signature (issuer JWKS), audience
// (the console client), expiry and nonce.
func (a *UIAuth) checkIDToken(ctx context.Context, raw, nonce string) error {
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		return a.OIDC.key(ctx, kid)
	}, jwt.WithIssuer(a.OIDC.Issuer), jwt.WithAudience(a.ClientID), jwt.WithExpirationRequired(), jwt.WithLeeway(30*time.Second),
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "PS256"}))
	if err != nil {
		return err
	}
	got, _ := claims["nonce"].(string)
	if subtle.ConstantTimeCompare([]byte(got), []byte(nonce)) != 1 {
		return errors.New("nonce mismatch")
	}
	return nil
}

// tokenExpiry reads exp from an already verified JWT.
func tokenExpiry(raw string) (time.Time, error) {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		return time.Time{}, err
	}
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil {
		return time.Time{}, errors.New("no exp")
	}
	return exp.Time, nil
}

// me reports who is signed in: subject and roles only, never the token.
func (a *UIAuth) me(c *gin.Context) {
	token, err := a.SessionToken(c.Request)
	if err != nil {
		problem(c, http.StatusUnauthorized, "unauthorized", "not signed in")
		return
	}
	p, err := a.OIDC.Authenticate(c.Request.Context(), token, nil)
	if err != nil {
		a.setCookie(c, UISessionCookie, "", "/", -1, http.SameSiteStrictMode)
		problem(c, http.StatusUnauthorized, "unauthorized", "session expired")
		return
	}
	roles := p.Roles
	if roles == nil {
		roles = []string{}
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"subject": p.Subject, "roles": roles})
}

func (a *UIAuth) logout(c *gin.Context) {
	a.setCookie(c, UISessionCookie, "", "/", -1, http.SameSiteStrictMode)
	c.Header("Cache-Control", "no-store")
	c.Status(http.StatusNoContent)
}

// serveAuth dispatches /ui/auth/*; it returns false for other paths.
func (a *UIAuth) serveAuth(c *gin.Context, name string, protect *http.CrossOriginProtection) bool {
	action, ok := strings.CutPrefix(name, "auth/")
	if !ok {
		return false
	}
	switch {
	case a == nil:
		problem(c, http.StatusNotFound, "not_found", "not found")
	case c.Request.Method == http.MethodGet && action == "login":
		a.login(c)
	case c.Request.Method == http.MethodGet && action == "callback":
		a.callback(c)
	case c.Request.Method == http.MethodGet && action == "me":
		a.me(c)
	case c.Request.Method == http.MethodPost && action == "logout":
		if err := protect.Check(c.Request); err != nil {
			problem(c, http.StatusForbidden, "cross_origin_rejected", "cross-origin request rejected")
			return true
		}
		a.logout(c)
	case action == "login" || action == "callback" || action == "me" || action == "logout":
		problem(c, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	default:
		problem(c, http.StatusNotFound, "not_found", "not found")
	}
	return true
}

// principalFromCookie authenticates a console session through chain.
func (a *UIAuth) principalFromCookie(ctx context.Context, r *http.Request, chain broker.AuthN) (broker.Principal, error) {
	token, err := a.SessionToken(r)
	if err != nil {
		return broker.Principal{}, err
	}
	return chain.Authenticate(ctx, token, metadata(r))
}
