package console

import (
	"context"
	"encoding/base32"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/dataplane/connector"

	"github.com/kochabx/airlock/internal/storage/sqlstore"

	"github.com/kochabx/airlock/internal/storage/memstore"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func newAccounts(t *testing.T) *sqlstore.AccountStore {
	t.Helper()
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "plans.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	sealer, err := sqlstore.ParseEncryptionKey(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	s, err := sqlstore.OpenAccounts(t.Context(), db, sealer)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// testNewTOTP mirrors app.newTOTP.
func testNewTOTP(account string, key []byte) (TOTPOffer, error) {
	key, uri, qr, err := approval.TOTPEnrollment(account, key)
	if err != nil {
		return TOTPOffer{}, err
	}
	return TOTPOffer{Key: key, URI: uri, QR: qr}, nil
}

// code returns a fresh TOTP code: the fixture clock moves one step first,
// so the replay guard never sees a code twice.
func (f *ssoFixture) code(key []byte) string {
	f.now = f.now.Add(31 * time.Second)
	return approval.TOTPCode(key, f.now.Unix()/30)
}

// completeTOTP finishes a pending session: it enrolls TOTP when due, or
// sends the enrolled key's code, and returns the signed-in cookie.
func (f *ssoFixture) completeTOTP(t *testing.T, pending *http.Cookie) *http.Cookie {
	t.Helper()
	var me struct {
		Username string `json:"username"`
		Stage    string `json:"stage"`
		Next     string `json:"next"`
	}
	w := f.do("GET", "/ui/auth/me", []*http.Cookie{pending})
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &me) != nil || me.Stage != stagePending {
		t.Fatalf("me (pending): %d %s", w.Code, w.Body)
	}
	if me.Next == nextEnroll {
		w = f.send("POST", "/ui/auth/totp/enroll", "", []*http.Cookie{pending})
		var offer struct {
			Secret string `json:"secret"`
			URI    string `json:"uri"`
			QR     string `json:"qr"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &offer) != nil || !strings.HasPrefix(offer.QR, "data:image/png;base64,") ||
			!strings.HasPrefix(offer.URI, "otpauth://totp/airlock:"+me.Username+"?") {
			t.Fatalf("enroll: %d %s", w.Code, w.Body)
		}
		key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(offer.Secret)
		if err != nil {
			t.Fatal(err)
		}
		f.totpKeys[me.Username] = key
		pending = cookie(w, UISessionCookie)
		// Enrolling again (a double-rendered page) offers the same key.
		again := f.send("POST", "/ui/auth/totp/enroll", "", []*http.Cookie{pending})
		var second struct {
			Secret string `json:"secret"`
		}
		if again.Code != http.StatusOK || json.Unmarshal(again.Body.Bytes(), &second) != nil || second.Secret != offer.Secret {
			t.Fatalf("second enroll offered another key: %d %s", again.Code, again.Body)
		}
		// A wrong code never stores the key.
		if w := f.send("POST", "/ui/auth/totp", `{"code":"000000"}`, []*http.Cookie{pending}); w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong enrollment code: %d", w.Code)
		}
		if u, _ := f.store.Get(t.Context(), me.Username); u.TOTPEnrolled {
			t.Fatal("key stored before a code confirmed it")
		}
	} else if me.Next != nextTOTP {
		t.Fatalf("unexpected next step %q", me.Next)
	}
	w = f.send("POST", "/ui/auth/totp", `{"code":"`+f.code(f.totpKeys[me.Username])+`"}`, []*http.Cookie{pending})
	session := cookie(w, UISessionCookie)
	if w.Code != http.StatusOK || session == nil {
		t.Fatalf("totp: %d %s", w.Code, w.Body)
	}
	return session
}

// signIn runs SSO and the TOTP step.
func (f *ssoFixture) signIn(t *testing.T) *http.Cookie {
	t.Helper()
	pending := cookie(f.callback(f.login(t)), UISessionCookie)
	if pending == nil {
		t.Fatal("no pending session")
	}
	return f.completeTOTP(t, pending)
}

// newConsole is a password-only console on a fresh account store, with
// API tokens as the bearer credential on every plane.
func newConsole(t *testing.T) *ssoFixture {
	f := &ssoFixture{now: time.Now(), totpKeys: map[string][]byte{}}
	f.store = newAccounts(t)
	key := make([]byte, 32)
	if _, err := f.store.IssueSetupToken(t.Context(), "setup-token", time.Hour); err != nil {
		t.Fatal(err)
	}
	tokens := sqlstore.TokenAuth{Store: f.store}
	f.auth = &UIAuth{
		Accounts: f.store, Bootstrap: f.store, Security: f.store, SessionKey: key, Now: func() time.Time { return f.now }, NewTOTP: testNewTOTP,
		TOTP: &approval.TOTP{Lookup: f.store.TOTPKey, Replay: &approval.MemoryReplay{}, Now: func() time.Time { return f.now }},
	}
	f.handler = HTTP{
		Agent: tokens, Reviewer: tokens, AdminAuth: tokens, Requester: tokens,
		Admin: fakeAdmin{}, Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Plans: approval.Desk{Store: memstore.NewPlanStore(), TOTP: approval.InsecureAcceptAnyTOTP()}, Audit: &audit.JSONL{Writer: io.Discard},
		Limits: RateLimits{Review: 1000, Admin: 1000}, UI: true, UIAuth: f.auth, Directory: f.store, APITokens: f.store, Security: f.store, TOTP: f.auth.TOTP,
		UserOptions: func(context.Context) (UserOptions, error) {
			return UserOptions{SystemRoles: iam.SystemRoles, Roles: []string{"sre"}}, nil
		},
	}.Handler()
	return f
}

func decodeJSON[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("%d %s: %v", w.Code, w.Body, err)
	}
	return v
}

// setupAdmin runs the first-run setup and returns a signed-in session.
func (f *ssoFixture) setupAdmin(t *testing.T) *http.Cookie {
	t.Helper()
	w := f.send("POST", "/ui/auth/setup", `{"token":"setup-token","username":"root","password":"correct horse battery"}`, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), nextEnroll) {
		t.Fatalf("setup: %d %s", w.Code, w.Body)
	}
	return f.completeTOTP(t, cookie(w, UISessionCookie))
}

func TestSetupRunsOnce(t *testing.T) {
	f := newConsole(t)
	if w := f.do("GET", "/ui/auth/methods", nil); !strings.Contains(w.Body.String(), `"setup":true`) || !strings.Contains(w.Body.String(), `"sso":false`) {
		t.Fatalf("methods before setup: %s", w.Body)
	}
	if w := f.send("POST", "/ui/auth/setup", `{"token":"guess","username":"mallory","password":"correct horse battery"}`, nil); w.Code != http.StatusForbidden {
		t.Fatalf("wrong setup token: %d", w.Code)
	}
	admin := f.setupAdmin(t)
	if w := f.do("GET", "/admin/users", []*http.Cookie{admin}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"root"`) {
		t.Fatalf("admin session: %d %s", w.Code, w.Body)
	}
	if w := f.send("POST", "/ui/auth/setup", `{"token":"setup-token","username":"mallory","password":"correct horse battery"}`, nil); w.Code != http.StatusNotFound {
		t.Fatalf("second setup: %d", w.Code)
	}
	if w := f.do("GET", "/ui/auth/methods", nil); !strings.Contains(w.Body.String(), `"setup":false`) {
		t.Fatalf("methods after setup: %s", w.Body)
	}
}

func TestPasswordSignIn(t *testing.T) {
	f := newConsole(t)
	admin := []*http.Cookie{f.setupAdmin(t)}
	w := f.send("POST", "/admin/users", `{"username":"alice","roles":["sre"]}`, admin)
	created := decodeJSON[struct {
		Password string        `json:"password"`
		User     sqlstore.User `json:"user"`
	}](t, w)
	if w.Code != http.StatusCreated || len(created.Password) < 10 || !created.User.MustChangePassword {
		t.Fatalf("create user: %d %s", w.Code, w.Body)
	}

	if w := f.send("POST", "/ui/auth/password", `{"username":"alice","password":"not the password"}`, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", w.Code)
	}
	w = f.send("POST", "/ui/auth/password", `{"username":"alice","password":"`+created.Password+`"}`, nil)
	pending := cookie(w, UISessionCookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), nextPassword) || pending == nil {
		t.Fatalf("temporary password: %d %s", w.Code, w.Body)
	}
	if w := f.send("POST", "/ui/auth/totp", `{"code":"123456"}`, []*http.Cookie{pending}); w.Code != http.StatusConflict {
		t.Fatalf("TOTP before the password change: %d", w.Code)
	}
	if w := f.send("POST", "/ui/auth/password/change", `{"password":"short"}`, []*http.Cookie{pending}); w.Code != http.StatusBadRequest {
		t.Fatalf("short password: %d", w.Code)
	}
	w = f.send("POST", "/ui/auth/password/change", `{"password":"alice's new password"}`, []*http.Cookie{pending})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), nextEnroll) {
		t.Fatalf("change: %d %s", w.Code, w.Body)
	}
	session := []*http.Cookie{f.completeTOTP(t, cookie(w, UISessionCookie))}
	if w := f.do("GET", "/account", session); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"totpEnrolled":true`) {
		t.Fatalf("account: %d %s", w.Code, w.Body)
	}
	for _, path := range []string{"/approvals", "/admin/users", "/admin/status"} {
		if w := f.do("GET", path, session); w.Code != http.StatusForbidden {
			t.Errorf("%s without its role: %d", path, w.Code)
		}
	}

	// The next login asks for the enrolled code, which works once.
	w = f.send("POST", "/ui/auth/password", `{"username":"alice","password":"alice's new password"}`, nil)
	if !strings.Contains(w.Body.String(), `"next":"totp"`) {
		t.Fatalf("second login: %s", w.Body)
	}
	pending = cookie(w, UISessionCookie)
	f.now = f.now.Add(31 * time.Second)
	code := approval.TOTPCode(f.totpKeys["alice"], f.now.Unix()/30)
	if w := f.send("POST", "/ui/auth/totp", `{"code":"`+code+`"}`, []*http.Cookie{pending}); w.Code != http.StatusOK {
		t.Fatalf("totp: %d %s", w.Code, w.Body)
	}
	if w := f.send("POST", "/ui/auth/totp", `{"code":"`+code+`"}`, []*http.Cookie{pending}); w.Code != http.StatusUnauthorized {
		t.Fatalf("replayed code: %d", w.Code)
	}

	// Disabling the user ends their session at once.
	if w := f.send("PUT", "/admin/users/alice", `{"roles":["sre"],"disabled":true}`, admin); w.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", w.Code, w.Body)
	}
	if w := f.do("GET", "/account", session); w.Code != http.StatusUnauthorized {
		t.Fatalf("session of a disabled user: %d", w.Code)
	}
	// Administrators cannot lock themselves out or self-escalate/change scope.
	if w := f.send("PUT", "/admin/users/root", `{"systemRoles":["approver"]}`, admin); w.Code != http.StatusConflict {
		t.Fatalf("drop own admin role: %d", w.Code)
	}
	if w := f.send("PUT", "/admin/users/root", `{"systemRoles":["admin","approver","break-glass","auditor"]}`, admin); w.Code != http.StatusConflict {
		t.Fatalf("self-escalate auditor: %d", w.Code)
	}
	if w := f.send("PUT", "/admin/users/root", `{"systemRoles":["admin","approver","break-glass"],"scopes":{"namespace":["orders"]}}`, admin); w.Code != http.StatusConflict {
		t.Fatalf("change own resource scope: %d", w.Code)
	}
	if w := f.send("PUT", "/admin/users/root", `{"systemRoles":["admin","approver","break-glass"],"larkOpenId":"ou_root"}`, admin); w.Code != http.StatusOK {
		t.Fatalf("update own larkOpenId: %d %s", w.Code, w.Body)
	}
}

func TestPasswordGuessingIsLimited(t *testing.T) {
	f := newConsole(t)
	f.setupAdmin(t)
	limited := false
	for range 8 {
		if w := f.send("POST", "/ui/auth/password", `{"username":"root","password":"wrong password!"}`, nil); w.Code == http.StatusTooManyRequests {
			limited = true
		}
	}
	if !limited {
		t.Fatal("no rate limit on password guesses")
	}
}

// TestSpoofedForwardedForIsIgnored: without trusted proxies the client
// cannot pick a fresh address per guess to dodge the per-address limit.
func TestSpoofedForwardedForIsIgnored(t *testing.T) {
	f := newConsole(t)
	f.setupAdmin(t)
	limited := false
	for i := range 8 {
		body := fmt.Sprintf(`{"username":"user%d","password":"wrong password!"}`, i)
		w := f.send("POST", "/ui/auth/password", body, nil, "X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i+1))
		if w.Code == http.StatusTooManyRequests {
			limited = true
		}
	}
	if !limited {
		t.Fatal("X-Forwarded-For reset the per-address limit")
	}
}

// TestLoginLimiterSurvivesKeyFlood: filling the table with fresh keys must
// not reset the budget of a key that is being guessed.
func TestLoginLimiterSurvivesKeyFlood(t *testing.T) {
	var l loginLimiter
	for range loginBurst {
		if !l.allow(t.Context(), nil, "user:root") {
			t.Fatal("burst refused")
		}
	}
	for i := range maxBuckets + 1 {
		l.allow(t.Context(), nil, fmt.Sprintf("user:flood%d", i))
	}
	if l.allow(t.Context(), nil, "user:root") {
		t.Fatal("key flood reset the drained bucket")
	}
	if l.local.Len() > maxBuckets {
		t.Fatalf("table grew past its bound: %d", l.local.Len())
	}
}

func TestResetTOTPForcesEnrollment(t *testing.T) {
	f := newConsole(t)
	admin := []*http.Cookie{f.setupAdmin(t)}
	w := f.send("POST", "/admin/users", `{"username":"bob","systemRoles":["approver"]}`, admin)
	temp := decodeJSON[struct {
		Password string `json:"password"`
	}](t, w).Password
	w = f.send("POST", "/ui/auth/password", `{"username":"bob","password":"`+temp+`"}`, nil)
	w = f.send("POST", "/ui/auth/password/change", `{"password":"bob's long password"}`, []*http.Cookie{cookie(w, UISessionCookie)})
	session := []*http.Cookie{f.completeTOTP(t, cookie(w, UISessionCookie))}
	if w := f.do("GET", "/approvals", session); w.Code != http.StatusOK {
		t.Fatalf("approver: %d", w.Code)
	}
	// A reset needs the administrator's own current TOTP.
	for _, body := range []string{"", `{}`, `{"totp":"000000"}`} {
		if w := f.send("POST", "/admin/users/bob/reset-totp", body, admin); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "totp_invalid") {
			t.Fatalf("reset with %q: %d %s", body, w.Code, w.Body)
		}
	}
	if w := f.do("GET", "/approvals", session); w.Code != http.StatusOK {
		t.Fatalf("a refused reset ended the session: %d", w.Code)
	}
	code := `{"totp":"` + f.code(f.totpKeys["root"]) + `"}`
	if w := f.send("POST", "/admin/users/bob/reset-totp", code, admin); w.Code != http.StatusNoContent {
		t.Fatalf("reset: %d %s", w.Code, w.Body)
	}
	// A code is single-use.
	if w := f.send("POST", "/admin/users/bob/reset-password", code, admin); w.Code != http.StatusForbidden {
		t.Fatalf("replayed code: %d %s", w.Code, w.Body)
	}
	if w := f.do("GET", "/approvals", session); w.Code != http.StatusUnauthorized {
		t.Fatalf("session survived a TOTP reset: %d", w.Code)
	}
	w = f.send("POST", "/ui/auth/password", `{"username":"bob","password":"bob's long password"}`, nil)
	if !strings.Contains(w.Body.String(), nextEnroll) {
		t.Fatalf("after reset: %s", w.Body)
	}
	if w := f.send("POST", "/admin/users/bob/reset-password", `{"totp":"000000"}`, admin); w.Code != http.StatusForbidden {
		t.Fatalf("reset password with a wrong code: %d %s", w.Code, w.Body)
	}
	w = f.send("POST", "/admin/users/bob/reset-password", `{"totp":"`+f.code(f.totpKeys["root"])+`"}`, admin)
	if w.Code != http.StatusOK || len(decodeJSON[struct {
		Password string `json:"password"`
	}](t, w).Password) != 20 {
		t.Fatalf("reset password: %d %s", w.Code, w.Body)
	}
}

// TestAdminCannotResetThemselves: an administrator changes their own
// password with the current one; the reset routes refuse the caller's own
// account even with a valid code.
func TestAdminCannotResetThemselves(t *testing.T) {
	f := newConsole(t)
	admin := []*http.Cookie{f.setupAdmin(t)}
	for _, route := range []string{"reset-password", "reset-totp"} {
		code := `{"totp":"` + f.code(f.totpKeys["root"]) + `"}`
		if w := f.send("POST", "/admin/users/root/"+route, code, admin); w.Code != http.StatusConflict {
			t.Fatalf("%s on self: %d %s", route, w.Code, w.Body)
		}
	}
	if u, _ := f.store.Get(t.Context(), "root"); !u.TOTPEnrolled {
		t.Fatal("self reset cleared the TOTP")
	}
	if w := f.do("GET", "/admin/users", admin); w.Code != http.StatusOK {
		t.Fatalf("session ended by a refused self reset: %d", w.Code)
	}
}

func TestAPITokensActAsTheirOwner(t *testing.T) {
	f := newConsole(t)
	admin := []*http.Cookie{f.setupAdmin(t)}
	w := f.send("POST", "/admin/users", `{"username":"carol","roles":["sre"],"scopes":{"namespace":["orders"]}}`, admin)
	temp := decodeJSON[struct {
		Password string `json:"password"`
	}](t, w).Password
	w = f.send("POST", "/ui/auth/password", `{"username":"carol","password":"`+temp+`"}`, nil)
	w = f.send("POST", "/ui/auth/password/change", `{"password":"carol's long password"}`, []*http.Cookie{cookie(w, UISessionCookie)})
	session := []*http.Cookie{f.completeTOTP(t, cookie(w, UISessionCookie))}

	w = f.send("POST", "/account/tokens", `{"name":"ci-agent","ttlDays":30}`, session)
	issued := decodeJSON[struct {
		Secret string         `json:"secret"`
		Token  sqlstore.Token `json:"token"`
	}](t, w)
	if w.Code != http.StatusCreated || !strings.HasPrefix(issued.Secret, sqlstore.TokenPrefix) {
		t.Fatalf("issue: %d %s", w.Code, w.Body)
	}
	if list := f.do("GET", "/account/tokens", session); strings.Contains(list.Body.String(), issued.Secret) || !strings.Contains(list.Body.String(), "ci-agent") {
		t.Fatalf("token list: %s", list.Body)
	}
	bearer := "Bearer " + issued.Secret
	if w := f.do("GET", "/account", nil, "Authorization", bearer); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"carol"`) {
		t.Fatalf("token as its owner: %d %s", w.Code, w.Body)
	}
	p, err := sqlstore.TokenAuth{Store: f.store}.Authenticate(t.Context(), issued.Secret, nil)
	if err != nil || p.Subject != "carol" || p.Agent != "ci-agent" || p.AllowedScopes["namespace"][0] != "orders" {
		t.Fatalf("principal: %+v %v", p, err)
	}
	for _, path := range []string{"/admin/users", "/admin/tokens"} {
		if w := f.do("GET", path, session); w.Code != http.StatusForbidden {
			t.Errorf("non-admin %s: %d", path, w.Code)
		}
	}
	if w := f.do("GET", "/admin/tokens", admin); !strings.Contains(w.Body.String(), issued.Token.ID) {
		t.Fatalf("admin token list: %s", w.Body)
	}
	if w := f.send("POST", "/admin/tokens/"+issued.Token.ID+"/revoke", "", admin); w.Code != http.StatusOK {
		t.Fatalf("admin revoke: %d %s", w.Code, w.Body)
	}
	if w := f.do("GET", "/account", nil, "Authorization", bearer); w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token: %d", w.Code)
	}
	// A console session cookie is never a bearer credential for /mcp.
	if w := f.do("POST", "/mcp", session); w.Code != http.StatusUnauthorized {
		t.Fatalf("/mcp with a console cookie: %d", w.Code)
	}
	var _ broker.AuthN = sqlstore.TokenAuth{}
}

func TestServiceAccountCredentialBoundary(t *testing.T) {
	f := newConsole(t)
	admin := []*http.Cookie{f.setupAdmin(t)}
	create := func(roles string) *httptest.ResponseRecorder {
		return f.send("POST", "/admin/users", `{"username":"multica","kind":"service","roles":[`+roles+`]}`, admin)
	}
	if w := create(`"admin"`); w.Code != http.StatusBadRequest {
		t.Fatalf("system role on service account: %d", w.Code)
	}
	if w := create(`"reader"`); w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"kind":"service"`) ||
		strings.Contains(w.Body.String(), `"password":`) {
		t.Fatalf("create service account: %d", w.Code)
	}
	w := f.send("POST", "/admin/users/multica/tokens", `{"name":"multica","ttlDays":30}`, admin)
	if w.Code != http.StatusCreated {
		t.Fatalf("issue service token: %d", w.Code)
	}
	issued := decodeJSON[struct {
		Secret string         `json:"secret"`
		Token  sqlstore.Token `json:"token"`
	}](t, w)
	bearer := "Bearer " + issued.Secret
	p, err := (sqlstore.TokenAuth{Store: f.store}).Authenticate(t.Context(), issued.Secret, nil)
	if err != nil || p.Subject != "multica" || p.AccountKind != broker.AccountKindService {
		t.Fatalf("service principal: %+v %v", p, err)
	}
	session := connect(t, f.handler, issued.Secret)
	if _, err := session.ListTools(t.Context(), nil); err != nil {
		t.Fatalf("service token cannot list MCP tools: %v", err)
	}
	for _, path := range []string{"/account", "/admin/users", "/approvals"} {
		if w := f.do("GET", path, nil, "Authorization", bearer); w.Code != http.StatusForbidden {
			t.Errorf("service credential accessed %s: %d", path, w.Code)
		}
	}
	if w := f.send("POST", "/admin/tokens/"+issued.Token.ID+"/revoke", "", admin); w.Code != http.StatusOK {
		t.Fatalf("revoke service token: %d", w.Code)
	}
	if _, err := session.ListTools(t.Context(), nil); err == nil {
		t.Fatal("revoked token retained its existing MCP session")
	}
	if _, err := (sqlstore.TokenAuth{Store: f.store}).Authenticate(t.Context(), issued.Secret, nil); err == nil {
		t.Fatal("revoked service token authenticated")
	}
}

// TestLoginLimiterShared: with shared counters the budget is spent across
// replicas (two limiters, one counter), and a failing counter refuses.
func TestLoginLimiterShared(t *testing.T) {
	shared := &connector.MemoryCounter{}
	var a, b loginLimiter
	for i := range loginBurst {
		l := &a
		if i%2 == 1 {
			l = &b
		}
		if !l.allow(t.Context(), shared, "user:root") {
			t.Fatalf("attempt %d refused", i)
		}
	}
	if a.allow(t.Context(), shared, "user:root") || b.allow(t.Context(), shared, "user:root") {
		t.Fatal("replicas granted more than the shared budget")
	}
}

func TestSharedLoginLimiterStopsAtIP(t *testing.T) {
	shared := &connector.MemoryCounter{}
	var limiter loginLimiter
	for range loginBurst {
		if !limiter.allow(t.Context(), shared, "ip:192.0.2.1") {
			t.Fatal("IP budget exhausted early")
		}
	}
	if limiter.allow(t.Context(), shared, "ip:192.0.2.1", "user:root") {
		t.Fatal("IP budget exceeded")
	}
	if n, err := shared.Get(t.Context(), "login:user:root"); err != nil || n != 0 {
		t.Fatalf("user counter = %d, %v", n, err)
	}
}
