package console

import (
	"context"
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

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/httpserver"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kochabx/airlock/internal/broker/netguard"
	"golang.org/x/sync/singleflight"
)

// Backend-for-frontend SSO for the --ui console. The browser never sees a
// token: airlock runs the Authorization Code + PKCE flow and verifies the
// tokens itself. A successful login records the user in the account store
// (grants from oidc.groups) and opens a pending console session that still
// needs the user's TOTP code, exactly like a password login.

// SSO is the console's httpserver.OIDC client (oidc.ui).
type SSO struct {
	OIDC *httpserver.OIDC
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string

	mu       sync.Mutex // guards metadata, fetched and failed
	metadata *providerMetadata
	fetched  time.Time
	failed   time.Time
	discover singleflight.Group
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

func (a *UIAuth) provider(ctx context.Context) (*providerMetadata, error) {
	sso := a.SSO
	sso.mu.Lock()
	metadata, fetched, failed := sso.metadata, sso.fetched, sso.failed
	sso.mu.Unlock()
	if metadata != nil && time.Since(fetched) < time.Hour {
		return metadata, nil
	}
	if time.Since(failed) < httpserver.IdPRetryBackoff {
		if metadata != nil {
			return metadata, nil
		}
		return nil, errors.New("httpserver.OIDC discovery unavailable")
	}
	ch := sso.discover.DoChan("discover", func() (any, error) {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), httpserver.IdPFetchTimeout)
		defer cancel()
		m, err := discoverProvider(fetchCtx, sso.OIDC)
		sso.mu.Lock()
		defer sso.mu.Unlock()
		if err != nil {
			sso.failed = time.Now()
			return nil, err
		}
		sso.metadata, sso.fetched = m, time.Now()
		return m, nil
	})
	if metadata != nil {
		return metadata, nil // stale metadata serves while discovery refreshes
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*providerMetadata), nil
	}
}

// discoverProvider fetches and checks the issuer's httpserver.OIDC metadata.
func discoverProvider(ctx context.Context, o *httpserver.OIDC) (*providerMetadata, error) {
	issuer := strings.TrimSuffix(o.Issuer, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	resp, err := o.HTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("httpserver.OIDC discovery: %s", resp.Status)
	}
	var m providerMetadata
	if err := json.UnmarshalRead(io.LimitReader(resp.Body, httpserver.MaxIdPResponseBytes), &m); err != nil {
		return nil, fmt.Errorf("httpserver.OIDC discovery: %w", err)
	}
	if strings.TrimSuffix(m.Issuer, "/") != issuer {
		return nil, errors.New("httpserver.OIDC discovery issuer does not match oidc.issuer")
	}
	for _, endpoint := range []string{m.AuthorizationEndpoint, m.TokenEndpoint} {
		if u, err := url.Parse(endpoint); err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, errors.New("httpserver.OIDC discovery endpoints must be https")
		}
	}
	return &m, nil
}

// login starts the flow: PKCE S256, state and nonce in a short-lived
// encrypted cookie, then a redirect to the IdP.
func (a *UIAuth) login(c *gin.Context) {
	m, err := a.provider(c.Request.Context())
	if err != nil {
		httpserver.Problem(c, http.StatusBadGateway, "sso_unavailable", "identity provider unavailable")
		return
	}
	tx := uiTransaction{
		State:    httpserver.RandomToken(),
		Nonce:    httpserver.RandomToken(),
		Verifier: httpserver.RandomToken() + httpserver.RandomToken(),
		Expires:  a.now().Add(uiTransactionTTL),
	}
	sealed, err := a.seal(UITransactionCookie, tx)
	if err != nil {
		httpserver.ProblemInternal(c)
		return
	}
	// Lax: the IdP's redirect back is a cross-site top-level navigation.
	a.setCookie(c, UITransactionCookie, sealed, "/ui/auth/", int(uiTransactionTTL.Seconds()), http.SameSiteLaxMode)
	challenge := sha256.Sum256([]byte(tx.Verifier))
	scopes := a.SSO.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile"}
	} else if !strings.Contains(" "+strings.Join(scopes, " ")+" ", " openid ") {
		scopes = append([]string{"openid"}, scopes...)
	}
	query := url.Values{
		"response_type": {"code"}, "client_id": {a.SSO.ClientID}, "redirect_uri": {a.SSO.RedirectURL},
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
		httpserver.Problem(c, http.StatusUnauthorized, "sso_failed", reason)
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
	idSubject, idExpires, err := a.checkIDToken(ctx, tokens.IDToken, tx.Nonce)
	if err != nil {
		fail("ID token rejected")
		return
	}
	p, err := a.SSO.OIDC.Authenticate(ctx, tokens.AccessToken, nil)
	if err != nil {
		fail("access token rejected: it must be a JWT for oidc.audience and match a group in oidc.groups")
		return
	}
	// Both tokens must name the same person: a mixed-up or substituted
	// access token never signs someone in as another subject.
	if subtle.ConstantTimeCompare([]byte(idSubject), []byte(p.Subject)) != 1 {
		_ = a.audit(ctx, p.Subject, "sso", broker.DecisionDeny, "sso_subject_mismatch")
		fail("ID token and access token name different subjects")
		return
	}
	notAfter := idExpires
	if exp, ok := tokenExpiry(tokens.AccessToken); ok && exp.Before(notAfter) {
		notAfter = exp
	}
	grants := iam.AccountProfile{SystemRoles: p.SystemRoles, Roles: p.Roles, Tenant: p.Tenant, Environments: p.AllowedEnvs, Scopes: p.AllowedScopes}
	u, err := a.Accounts.UpsertOIDC(ctx, p.Subject, grants)
	if err != nil {
		_ = a.audit(ctx, p.Subject, "sso", broker.DecisionDeny, "sso_rejected")
		fail("this identity cannot sign in here (a local user has the same name, or the account is invalid)")
		return
	}
	if u.Disabled {
		_ = a.audit(ctx, u.Username, "sso", broker.DecisionDeny, "account_disabled")
		fail("account disabled")
		return
	}
	if !a.audit(ctx, u.Username, "sso", broker.DecisionAllow, "first_factor_ok") {
		a.setCookie(c, UITransactionCookie, "", "/ui/auth/", -1, http.SameSiteLaxMode)
		httpserver.ProblemAuditUnavailable(c)
		return
	}
	a.setCookie(c, UITransactionCookie, "", "/ui/auth/", -1, http.SameSiteLaxMode)
	if err := a.issue(c, u, methodSSO, stagePending, nil, notAfter); err != nil {
		fail("session could not be issued")
		return
	}
	c.Header("Cache-Control", "no-store")
	// The console finds the pending session and asks for the TOTP code.
	c.Redirect(http.StatusFound, "/ui/")
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
}

func (a *UIAuth) redeem(ctx context.Context, m *providerMetadata, code, verifier string) (tokenResponse, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {a.SSO.RedirectURL},
		"code_verifier": {verifier},
		"client_id":     {a.SSO.ClientID},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResponse{}, err
	}
	req.Header.Set("Content-Type", httpserver.ContentTypeForm)
	req.Header.Set("Accept", httpserver.ContentTypeJSON)
	if a.SSO.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(a.SSO.ClientID), url.QueryEscape(a.SSO.ClientSecret))
	}
	client := *a.SSO.OIDC.HTTPClient()
	client.CheckRedirect = netguard.NoRedirect
	resp, err := client.Do(req)
	if err != nil {
		return tokenResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return tokenResponse{}, fmt.Errorf("token endpoint: %s", resp.Status)
	}
	var out tokenResponse
	if err := json.UnmarshalRead(io.LimitReader(resp.Body, httpserver.MaxIdPResponseBytes), &out); err != nil {
		return tokenResponse{}, err
	}
	if out.AccessToken == "" || out.IDToken == "" || !strings.EqualFold(out.TokenType, "bearer") {
		return tokenResponse{}, errors.New("token endpoint returned no bearer access token and ID token")
	}
	return out, nil
}

// checkIDToken verifies the ID token's signature (issuer JWKS), audience
// (the console client), expiry and nonce.
func (a *UIAuth) checkIDToken(ctx context.Context, raw, nonce string) (subject string, expires time.Time, err error) {
	claims := jwt.MapClaims{}
	_, err = jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		return a.SSO.OIDC.Key(ctx, kid)
	}, jwt.WithIssuer(a.SSO.OIDC.Issuer), jwt.WithAudience(a.SSO.ClientID), jwt.WithExpirationRequired(), jwt.WithLeeway(httpserver.ClockSkew),
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "PS256"}))
	if err != nil {
		return "", time.Time{}, err
	}
	got, _ := claims["nonce"].(string)
	if subtle.ConstantTimeCompare([]byte(got), []byte(nonce)) != 1 {
		return "", time.Time{}, errors.New("nonce mismatch")
	}
	claim := a.SSO.OIDC.SubjectClaim
	if claim == "" {
		claim = "sub"
	}
	subject, _ = httpserver.ClaimPath(claims, claim).(string)
	if subject == "" {
		return "", time.Time{}, errors.New("ID token has no subject")
	}
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil {
		return "", time.Time{}, errors.New("ID token has no expiry")
	}
	return subject, exp.Time, nil
}

// tokenExpiry reads exp from a JWT whose signature was already verified.
func tokenExpiry(raw string) (time.Time, bool) {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		return time.Time{}, false
	}
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil {
		return time.Time{}, false
	}
	return exp.Time, true
}
