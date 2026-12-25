package console

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker/iam"

	"github.com/kochabx/airlock/internal/storage/sqlstore"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kochabx/airlock/internal/storage/memstore"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// mockIdP is an OIDC provider with discovery, an authorization endpoint
// that records the PKCE challenge, a token endpoint that enforces it, and
// a JWKS.
type mockIdP struct {
	*httptest.Server
	key   *rsa.PrivateKey
	mu    sync.Mutex
	codes map[string]pendingCode
	// Overrides for negative tests. roles are the IdP groups in the token.
	idNonce  string
	roles    []any
	tokenTTL time.Duration
}

type pendingCode struct{ challenge, nonce, redirect string }

func newMockIdP(t *testing.T) *mockIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &mockIdP{key: key, codes: map[string]pendingCode{}, roles: []any{"approver", "admin"}, tokenTTL: time.Hour}
	mux := http.NewServeMux()
	idp.Server = httptest.NewTLSServer(mux)
	t.Cleanup(idp.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, map[string]any{"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize", "token_endpoint": idp.URL + "/token"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, map[string]any{"keys": []any{map[string]any{
			"kid": "k1", "kty": "RSA", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.ParseForm() != nil || r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("client_id") != "console" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		idp.mu.Lock()
		pending, ok := idp.codes[r.Form.Get("code")]
		delete(idp.codes, r.Form.Get("code"))
		idp.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != pending.challenge || r.Form.Get("redirect_uri") != pending.redirect {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		nonce := pending.nonce
		if idp.idNonce != "" {
			nonce = idp.idNonce
		}
		exp := time.Now().Add(idp.tokenTTL).Unix()
		_ = json.MarshalWrite(w, map[string]any{
			"token_type":   "Bearer",
			"access_token": idp.sign(jwt.MapClaims{"iss": idp.URL, "aud": "airlock", "sub": "alice", "groups": idp.roles, "exp": exp}),
			"id_token":     idp.sign(jwt.MapClaims{"iss": idp.URL, "aud": "console", "sub": "alice", "nonce": nonce, "exp": exp}),
		})
	})
	return idp
}

func (idp *mockIdP) sign(claims jwt.MapClaims) string {
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "k1"
	raw, _ := token.SignedString(idp.key)
	return raw
}

// authorize plays the user approving the login at the IdP: it reads the
// authorization request and returns the callback URL with a code.
func (idp *mockIdP) authorize(t *testing.T, location string) url.Values {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(location, idp.URL+"/authorize?") {
		t.Fatalf("not redirected to the IdP: %q", location)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("state") == "" || q.Get("nonce") == "" || !strings.Contains(q.Get("scope"), "openid") {
		t.Fatalf("authorization request: %v", q)
	}
	code := "code-" + q.Get("state")[:8]
	idp.mu.Lock()
	idp.codes[code] = pendingCode{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), redirect: q.Get("redirect_uri")}
	idp.mu.Unlock()
	return url.Values{"code": {code}, "state": {q.Get("state")}}
}

type ssoFixture struct {
	idp     *mockIdP
	auth    *UIAuth
	store   *sqlstore.AccountStore
	handler http.Handler
	now     time.Time
	// totpKeys remembers enrolled keys per user so a test can sign in again.
	totpKeys map[string][]byte
}

func newSSO(t *testing.T) *ssoFixture {
	idp := newMockIdP(t)
	f := &ssoFixture{idp: idp, now: time.Now(), totpKeys: map[string][]byte{}}
	oidc := &OIDC{Issuer: idp.URL, Audience: "airlock", JWKSURL: idp.URL + "/jwks", Client: idp.Client(),
		Groups: map[string]GroupGrant{"approver": {SystemRoles: []string{"approver"}}, "admin": {SystemRoles: []string{"admin"}}}}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	f.store = newAccounts(t)
	f.auth = &UIAuth{
		// The verifier shares the fixture clock: f.code advances it a step per code.
		Accounts: f.store, Bootstrap: f.store, Security: f.store, TOTP: &approval.TOTP{Lookup: f.store.TOTPKey, Replay: &approval.MemoryReplay{}, Now: func() time.Time { return f.now }},
		SSO:        &SSO{OIDC: oidc, ClientID: "console", RedirectURL: "https://gw.example/ui/auth/callback"},
		SessionKey: key, Now: func() time.Time { return f.now }, NewTOTP: testNewTOTP,
	}
	f.handler = HTTP{
		Agent:     Tokens{"agent-token": {Subject: "agent"}},
		Reviewer:  Chain{Tokens{"rev-token": {Subject: "bob", SystemRoles: []string{iam.RoleApprover}}}, oidc},
		AdminAuth: Chain{Tokens{"admin-token": {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}}, oidc},
		Requester: Chain{Tokens{"rev-token": {Subject: "bob"}}, oidc},
		Admin:     fakeAdmin{}, Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Plans: approval.Desk{Store: memstore.NewPlanStore(), TOTP: approval.InsecureAcceptAnyTOTP()}, Audit: &audit.JSONL{Writer: io.Discard},
		Limits: RateLimits{Review: 1000, Admin: 1000}, UI: true, UIAuth: f.auth, Directory: f.store, APITokens: f.store, Security: f.store,
	}.Handler()
	return f
}

func (f *ssoFixture) do(method, target string, cookies []*http.Cookie, headers ...string) *httptest.ResponseRecorder {
	return f.send(method, target, "", cookies, headers...)
}

func (f *ssoFixture) send(method, target, body string, cookies []*http.Cookie, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	return w
}

func cookie(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// login runs /ui/auth/login and returns the transaction cookie and the
// callback query the IdP would send back.
func (f *ssoFixture) login(t *testing.T) (*http.Cookie, url.Values) {
	t.Helper()
	w := f.do("GET", "/ui/auth/login", nil)
	if w.Code != http.StatusFound {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	tx := cookie(w, UITransactionCookie)
	if tx == nil || !tx.HttpOnly || tx.SameSite != http.SameSiteLaxMode || tx.Path != "/ui/auth/" || !tx.Secure || tx.MaxAge <= 0 || tx.MaxAge > 600 {
		t.Fatalf("transaction cookie: %+v", tx)
	}
	return tx, f.idp.authorize(t, w.Header().Get("Location"))
}

func (f *ssoFixture) callback(tx *http.Cookie, q url.Values) *httptest.ResponseRecorder {
	var cookies []*http.Cookie
	if tx != nil {
		cookies = []*http.Cookie{tx}
	}
	return f.do("GET", "/ui/auth/callback?"+q.Encode(), cookies)
}

func TestSSOLoginFlow(t *testing.T) {
	f := newSSO(t)
	w := f.callback(f.login(t))
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/ui/" {
		t.Fatalf("callback: %d %s", w.Code, w.Body)
	}
	pending := cookie(w, UISessionCookie)
	if pending == nil || !pending.HttpOnly || !pending.Secure || pending.SameSite != http.SameSiteStrictMode || pending.Path != "/" {
		t.Fatalf("session cookie: %+v", pending)
	}
	if pending.MaxAge <= 0 || pending.MaxAge > int(pendingTTL.Seconds()) {
		t.Fatalf("pending session lives too long: max-age %d", pending.MaxAge)
	}
	if strings.Contains(pending.Value, ".") || strings.Contains(pending.Value, "eyJ") {
		t.Fatal("session cookie carries a readable JWT")
	}
	if c := cookie(w, UITransactionCookie); c == nil || c.MaxAge >= 0 {
		t.Fatalf("transaction cookie not cleared: %+v", c)
	}
	// SSO alone is a first factor: nothing opens before the TOTP step.
	for _, path := range []string{"/approvals", "/admin/status", "/account"} {
		if w := f.do("GET", path, []*http.Cookie{pending}); w.Code != http.StatusUnauthorized {
			t.Errorf("%s with a pending session: %d", path, w.Code)
		}
	}
	u, err := f.store.Get(t.Context(), "alice")
	if err != nil || u.Source != sqlstore.SourceOIDC || !u.HasRole("admin") || !u.HasRole("approver") {
		t.Fatalf("SSO user not recorded with group grants: %+v %v", u, err)
	}
	session := f.completeTOTP(t, pending)
	if session.MaxAge <= int(pendingTTL.Seconds()) || session.MaxAge > int(sessionTTL.Seconds()) {
		t.Fatalf("signed-in session max-age %d", session.MaxAge)
	}
	cookies := []*http.Cookie{session}

	me := f.do("GET", "/ui/auth/me", cookies)
	var who struct {
		Subject     string   `json:"subject"`
		SystemRoles []string `json:"systemRoles"`
	}
	if me.Code != http.StatusOK || json.Unmarshal(me.Body.Bytes(), &who) != nil || who.Subject != "alice" || len(who.SystemRoles) != 2 {
		t.Fatalf("me: %d %s", me.Code, me.Body)
	}
	if strings.Contains(me.Body.String(), "eyJ") || strings.Contains(me.Body.String(), "token") {
		t.Fatalf("me leaks a token: %s", me.Body)
	}
	// The cookie authenticates the review and admin APIs for a user who
	// holds their roles.
	for _, path := range []string{"/approvals?state=planned", "/admin/status", "/admin/snapshot"} {
		if w := f.do("GET", path, cookies); w.Code != http.StatusOK {
			t.Errorf("%s with session: %d %s", path, w.Code, w.Body)
		}
	}
	if w := f.do("POST", "/admin/sync", cookies, "Sec-Fetch-Site", "same-origin"); w.Code != http.StatusAccepted {
		t.Errorf("same-origin admin POST with session: %d", w.Code)
	}
	// Bearer tokens keep working alongside, and win over the cookie.
	if w := f.do("GET", "/admin/status", cookies, "Authorization", "Bearer rev-token"); w.Code != http.StatusUnauthorized {
		t.Errorf("reviewer bearer on admin route with an admin cookie: %d", w.Code)
	}
	if w := f.do("GET", "/admin/status", nil, "Authorization", "Bearer admin-token"); w.Code != http.StatusOK {
		t.Errorf("admin bearer: %d", w.Code)
	}
	// The agent endpoint never accepts the console cookie.
	if w := f.do("POST", "/mcp", cookies); w.Code != http.StatusUnauthorized {
		t.Errorf("/mcp with console cookie: %d", w.Code)
	}

	// Logout: cross-site is refused, same-origin clears the cookie.
	if w := f.do("POST", "/ui/auth/logout", cookies, "Sec-Fetch-Site", "cross-site"); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site logout: %d", w.Code)
	}
	out := f.do("POST", "/ui/auth/logout", cookies, "Sec-Fetch-Site", "same-origin")
	if c := cookie(out, UISessionCookie); out.Code != http.StatusNoContent || c == nil || c.MaxAge >= 0 {
		t.Fatalf("logout: %d %+v", out.Code, c)
	}
	// A copy of the signed-out cookie no longer works.
	if w := f.do("GET", "/ui/auth/me", cookies); w.Code != http.StatusUnauthorized {
		t.Fatalf("copied cookie after logout: %d", w.Code)
	}
	if w := f.do("GET", "/ui/auth/login", nil); w.Code != http.StatusFound {
		t.Fatalf("second login: %d", w.Code)
	}
}

func TestSSORoleIsolation(t *testing.T) {
	f := newSSO(t)
	f.idp.roles = []any{"approver"}
	cookies := []*http.Cookie{f.signIn(t)}
	if w := f.do("GET", "/approvals", cookies); w.Code != http.StatusOK {
		t.Errorf("approver on review route: %d", w.Code)
	}
	if w := f.do("GET", "/admin/status", cookies); w.Code != http.StatusForbidden {
		t.Errorf("approver-only session on admin route: %d", w.Code)
	}
}

func TestSSORejectsForgedFlows(t *testing.T) {
	f := newSSO(t)

	tx, q := f.login(t)
	bad := url.Values{"code": q["code"], "state": {"forged"}}
	if w := f.callback(tx, bad); w.Code != http.StatusUnauthorized || cookie(w, UISessionCookie) != nil {
		t.Errorf("state mismatch: %d", w.Code)
	}

	_, q = f.login(t)
	if w := f.callback(nil, q); w.Code != http.StatusUnauthorized {
		t.Errorf("missing transaction cookie: %d", w.Code)
	}

	tx, q = f.login(t)
	tampered := *tx
	raw := []byte(tampered.Value)
	raw[len(raw)/2] ^= 1
	tampered.Value = string(raw)
	if w := f.callback(&tampered, q); w.Code != http.StatusUnauthorized {
		t.Errorf("tampered transaction cookie: %d", w.Code)
	}

	// A transaction cookie cannot be replayed as a session cookie.
	tx, _ = f.login(t)
	swapped := &http.Cookie{Name: UISessionCookie, Value: tx.Value}
	if w := f.do("GET", "/admin/status", []*http.Cookie{swapped}); w.Code != http.StatusUnauthorized {
		t.Errorf("transaction cookie accepted as session: %d", w.Code)
	}

	// Wrong PKCE verifier: the code from one login used with another's cookie.
	tx1, _ := f.login(t)
	_, q2 := f.login(t)
	if w := f.callback(tx1, q2); w.Code != http.StatusUnauthorized {
		t.Errorf("cross-transaction code: %d", w.Code)
	}

	f.idp.idNonce = "replayed"
	tx, q = f.login(t)
	if w := f.callback(tx, q); w.Code != http.StatusUnauthorized || cookie(w, UISessionCookie) != nil {
		t.Errorf("nonce mismatch: %d", w.Code)
	}
	f.idp.idNonce = ""

	// Expired transaction.
	tx, q = f.login(t)
	f.now = f.now.Add(11 * time.Minute)
	if w := f.callback(tx, q); w.Code != http.StatusUnauthorized {
		t.Errorf("expired transaction: %d", w.Code)
	}
	f.now = time.Now()

	// A token whose groups match nothing in oidc.groups never signs in.
	f.idp.roles = []any{"elsewhere"}
	tx, q = f.login(t)
	if w := f.callback(tx, q); w.Code != http.StatusUnauthorized || cookie(w, UISessionCookie) != nil {
		t.Errorf("unmapped groups: %d", w.Code)
	}
	f.idp.roles = []any{"approver", "admin"}

	// Tampered session cookie.
	session := f.signIn(t)
	broken := *session
	raw = []byte(broken.Value)
	raw[5] ^= 1
	broken.Value = string(raw)
	if w := f.do("GET", "/admin/status", []*http.Cookie{&broken}); w.Code != http.StatusUnauthorized {
		t.Errorf("tampered session: %d", w.Code)
	}
	// A session from another key (another deployment) is rejected.
	other := &UIAuth{SessionKey: make([]byte, 32)}
	u, _ := f.store.Get(t.Context(), "alice")
	foreign, _ := other.seal(UISessionCookie, uiSession{User: "alice", Gen: u.Generation, Stage: stageActive, Expires: time.Now().Add(time.Hour)})
	if w := f.do("GET", "/admin/status", []*http.Cookie{{Name: UISessionCookie, Value: foreign}}); w.Code != http.StatusUnauthorized {
		t.Errorf("foreign-key session: %d", w.Code)
	}

	// CSRF: a cross-site POST with a valid session is refused.
	if w := f.do("POST", "/admin/sync", []*http.Cookie{session}, "Sec-Fetch-Site", "cross-site"); w.Code != http.StatusForbidden {
		t.Errorf("cross-site admin POST: %d", w.Code)
	}
	if w := f.do("POST", "/approvals/0190b4c8-0000-7000-8000-000000000000", []*http.Cookie{session}, "Origin", "https://evil.example"); w.Code != http.StatusForbidden {
		t.Errorf("cross-origin approve: %d", w.Code)
	}

	// Expiry: a signed-in session lasts sessionTTL.
	f.now = f.now.Add(sessionTTL + time.Minute)
	if w := f.do("GET", "/ui/auth/me", []*http.Cookie{session}); w.Code != http.StatusUnauthorized {
		t.Errorf("expired session /me: %d", w.Code)
	}
	if w := f.do("GET", "/admin/status", []*http.Cookie{session}); w.Code != http.StatusUnauthorized {
		t.Errorf("expired session on admin: %d", w.Code)
	}
}

func TestSSODisabledAndCSPUnchanged(t *testing.T) {
	for name, h := range map[string]http.Handler{
		"no ui":      HTTP{Agent: Tokens{"a": {Subject: "a"}}, Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil), UIAuth: &UIAuth{}}.Handler(),
		"no sign-in": consoleHandler(t, true, nil),
	} {
		for _, path := range []string{"/ui/auth/login", "/ui/auth/callback?code=x&state=y", "/ui/auth/me"} {
			if w := send(h, "", "GET", path, ""); w.Code != http.StatusNotFound {
				t.Errorf("%s %s: %d", name, path, w.Code)
			}
		}
		if w := send(h, "", "POST", "/ui/auth/logout", ""); w.Code != http.StatusNotFound {
			t.Errorf("%s logout: %d", name, w.Code)
		}
	}
	f := newSSO(t)
	for _, path := range []string{"/ui/", "/ui/auth/login", "/ui/auth/me"} {
		csp := f.do("GET", path, nil).Header().Get("Content-Security-Policy")
		if csp != uiCSP || !strings.Contains(csp, "connect-src 'self';") || strings.Contains(csp, f.idp.URL) {
			t.Errorf("%s CSP changed: %q", path, csp)
		}
	}
	if w := f.do("GET", "/ui/auth/logout", nil); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET logout: %d", w.Code)
	}
	// Without oidc.ui the SSO routes do not exist; the password does.
	f.auth.SSO = nil
	if w := f.do("GET", "/ui/auth/login", nil); w.Code != http.StatusNotFound {
		t.Errorf("login without SSO: %d", w.Code)
	}
	if w := f.do("GET", "/ui/auth/methods", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"sso":false`) {
		t.Errorf("methods without SSO: %d %s", w.Code, w.Body)
	}
}

func TestConsoleRejectsUnsupportedAuthorizationWithSession(t *testing.T) {
	f := newSSO(t)
	cookies := []*http.Cookie{f.signIn(t)}
	if w := f.do("GET", "/account", cookies); w.Code != http.StatusOK {
		t.Fatalf("session status = %d", w.Code)
	}
	if w := f.do("GET", "/account", cookies, "Authorization", "Basic Zml4dHVyZQ=="); w.Code != http.StatusUnauthorized {
		t.Fatalf("unsupported authorization status = %d", w.Code)
	}
}
