package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/sqlstore"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestOAuthEndToEnd plays an MCP client (Claude Code, Cursor) against the
// built-in authorization server: discovery from a 401, dynamic client
// registration, PKCE authorization through the console (password and
// TOTP) with consent, /mcp with the access token, refresh rotation with
// replay detection, revocation from the account page, and immediate
// invalidation when the account is disabled.
func TestOAuthEndToEnd(t *testing.T) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "test-mcp", Version: "1.0.0"}, nil)
	srv.AddTool(&mcp.Tool{
		Name:        "pods_list",
		Description: "List pods",
		InputSchema: map[string]any{"type": "object"},
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)
	upstream := ts.URL
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	base := "http://" + addr
	dir := t.TempDir()
	key := func() string { b := make([]byte, 32); _, _ = rand.Read(b); return base64.StdEncoding.EncodeToString(b) }
	t.Setenv("E2E_SESSION_KEY", key())
	files := map[string]string{
		"airlock.yaml": `listen: ` + addr + `
publicUrl: ` + base + `
storage: {path: airlock.db}
secretKey: "${E2E_SESSION_KEY}"
audit: {file: audit.jsonl}
upstreamsFile: upstreams.yaml
authorizationServer: {}
roles:
  reader:
    enabled: true
    permissions: [{kind: tool, upstreams: [dev], match: [pods_list]}]
`,
		"upstreams.yaml": "upstreams:\n  dev:\n    transport: http\n    endpoint: " + upstream + "\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(dir, "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	users, err := sqlstore.OpenAccounts(t.Context(), db, nil)
	if err != nil {
		t.Fatal(err)
	}
	const password = "correct horse battery staple"
	if _, err := users.Bootstrap(t.Context(), "alice", password); err != nil {
		t.Fatal(err)
	}
	if _, err := users.Update(t.Context(), "alice", sqlstore.Profile{SystemRoles: []string{"admin", "approver", "break-glass"}, Roles: []string{"reader"}}, false); err != nil {
		t.Fatal(err)
	}
	// Keep a second active admin so disabling alice later is allowed.
	if _, _, err := users.Create(t.Context(), "bob", sqlstore.Profile{SystemRoles: []string{"admin"}}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() {
		served <- Serve(ctx, filepath.Join(dir, "airlock.yaml"), slog.New(slog.DiscardHandler), ServeOptions{UI: true})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	waitReady(t, base)

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// Discovery starts from a 401 on /mcp.
	resp := do(t, plain, http.MethodPost, base+"/mcp", "application/json", `{}`, nil)
	_ = resp.Body.Close()
	challenge := resp.Header.Get("WWW-Authenticate")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(challenge, `resource_metadata="`+base+`/.well-known/oauth-protected-resource/mcp"`) {
		t.Fatalf("401 challenge: %d %q", resp.StatusCode, challenge)
	}
	var resource struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	resResp := do(t, plain, http.MethodGet, base+"/.well-known/oauth-protected-resource/mcp", "", "", nil)
	decode(t, resResp, &resource)
	_ = resResp.Body.Close()
	if resource.Resource != base+"/mcp" || len(resource.AuthorizationServers) != 1 || resource.AuthorizationServers[0] != base {
		t.Fatalf("resource metadata: %+v", resource)
	}
	var meta map[string]any
	metaResp := do(t, plain, http.MethodGet, base+"/.well-known/oauth-authorization-server", "", "", nil)
	decode(t, metaResp, &meta)
	_ = metaResp.Body.Close()
	if meta["registration_endpoint"] != base+"/oauth/register" || fmt.Sprint(meta["code_challenge_methods_supported"]) != "[S256]" {
		t.Fatalf("server metadata: %v", meta)
	}

	// Registration refuses foreign redirect URIs.
	badReg := do(t, plain, http.MethodPost, base+"/oauth/register", "application/json",
		`{"client_name":"evil","redirect_uris":["https://evil.example/cb"]}`, nil)
	_ = badReg.Body.Close()
	if badReg.StatusCode != http.StatusBadRequest {
		t.Fatalf("foreign redirect registered: %d", badReg.StatusCode)
	}
	const redirect = "http://127.0.0.1:33418/callback"
	var client struct {
		ClientID string `json:"client_id"`
	}
	resp = do(t, plain, http.MethodPost, base+"/oauth/register", "application/json",
		`{"client_name":"Claude Code","redirect_uris":["`+redirect+`"],"grant_types":["authorization_code","refresh_token"],"token_endpoint_auth_method":"none"}`, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register: %d", resp.StatusCode)
	}
	decode(t, resp, &client)

	authorize := func(verifier, state string) url.Values {
		sum := sha256.Sum256([]byte(verifier))
		return url.Values{
			"response_type": {"code"}, "client_id": {client.ClientID}, "redirect_uri": {redirect}, "state": {state},
			"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
			"resource": {base + "/mcp"}, "scope": {"mcp"},
		}
	}
	verifier := strings.Repeat("v", 50)
	query := authorize(verifier, "xyz")
	resp = do(t, browser, http.MethodGet, base+"/oauth/authorize?"+query.Encode(), "", "", nil)
	_ = resp.Body.Close()
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusFound || (!strings.HasPrefix(loc, "/ui/#/oauth?") && !strings.HasPrefix(loc, base+"/ui/#/oauth?")) {
		t.Fatalf("authorize: %d %q", resp.StatusCode, loc)
	}
	// Without PKCE the client gets an error at its redirect URI.
	noPKCE := authorize(verifier, "s")
	noPKCE.Del("code_challenge")
	if loc := do(t, browser, http.MethodGet, base+"/oauth/authorize?"+noPKCE.Encode(), "", "", nil).Header.Get("Location"); !strings.HasPrefix(loc, redirect+"?") ||
		!strings.Contains(loc, "error=invalid_request") {
		t.Fatalf("missing PKCE: %q", loc)
	}
	// Consent needs a console session.
	if resp := do(t, browser, http.MethodGet, base+"/oauth/consent?"+query.Encode(), "", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("consent without sign-in: %d", resp.StatusCode)
	}

	// Console sign-in: password, then TOTP enrollment and a code.
	expect(t, do(t, browser, http.MethodPost, base+"/ui/auth/password", "application/json",
		`{"username":"alice","password":"`+password+`"}`, nil), http.StatusOK)
	var enroll struct {
		Secret string `json:"secret"`
	}
	decode(t, do(t, browser, http.MethodPost, base+"/ui/auth/totp/enroll", "application/json", `{}`, nil), &enroll)
	totpKey, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enroll.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code := approval.TOTPCode(totpKey, time.Now().Unix()/30)
	expect(t, do(t, browser, http.MethodPost, base+"/ui/auth/totp", "application/json", `{"code":"`+code+`"}`, nil), http.StatusOK)

	var consent struct {
		Consent struct {
			ClientName string `json:"clientName"`
		} `json:"consent"`
	}
	decode(t, do(t, browser, http.MethodGet, base+"/oauth/consent?"+query.Encode(), "", "", nil), &consent)
	if consent.Consent.ClientName != "Claude Code" {
		t.Fatalf("consent: %+v", consent)
	}
	// An API-token style request cannot consent.
	if resp := do(t, browser, http.MethodGet, base+"/oauth/consent?"+query.Encode(), "", "", map[string]string{"Authorization": "Bearer x"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bearer consent: %d", resp.StatusCode)
	}
	codeFor := func(q url.Values) string {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"approve": true, "request": map[string]string{
			"responseType": "code", "clientId": q.Get("client_id"), "redirectUri": q.Get("redirect_uri"), "state": q.Get("state"),
			"codeChallenge": q.Get("code_challenge"), "codeChallengeMethod": "S256", "resource": q.Get("resource"), "scope": q.Get("scope"),
		}})
		var out struct {
			RedirectTo string `json:"redirectTo"`
		}
		decode(t, do(t, browser, http.MethodPost, base+"/oauth/consent", "application/json", string(body), nil), &out)
		u, err := url.Parse(out.RedirectTo)
		if err != nil || !strings.HasPrefix(out.RedirectTo, redirect+"?") || u.Query().Get("state") != q.Get("state") || u.Query().Get("iss") != base {
			t.Fatalf("consent redirect: %q", out.RedirectTo)
		}
		return u.Query().Get("code")
	}
	authCode := codeFor(query)

	type tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		Error        string `json:"error"`
	}
	token := func(form url.Values) (int, tokens) {
		t.Helper()
		resp := do(t, plain, http.MethodPost, base+"/oauth/token", "application/x-www-form-urlencoded", form.Encode(), nil)
		var out tokens
		decode(t, resp, &out)
		return resp.StatusCode, out
	}
	exchange := url.Values{"grant_type": {"authorization_code"}, "code": {authCode}, "redirect_uri": {redirect},
		"client_id": {client.ClientID}, "resource": {base + "/mcp"}}
	exchange.Set("code_verifier", strings.Repeat("w", 50))
	if status, out := token(exchange); status != http.StatusBadRequest || out.Error != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %+v", status, out)
	}
	// The failed attempt spent the code: a code is single use.
	authCode = codeFor(query)
	exchange.Set("code", authCode)
	exchange.Set("code_verifier", verifier)
	status, first := token(exchange)
	if status != http.StatusOK || first.AccessToken == "" || first.RefreshToken == "" {
		t.Fatalf("exchange: %d %+v", status, first)
	}
	if status, out := token(exchange); status != http.StatusBadRequest || out.Error != "invalid_grant" {
		t.Fatalf("code reuse: %d %+v", status, out)
	}

	// Approve the discovered tool in catalog store and trigger /admin/sync so runtime picks it up.
	catalogStore, err := sqlstore.OpenCapabilities(t.Context(), db, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalogStore.ApproveTool(t.Context(), "dev", "pods_list", "", &brokercp.ToolSpec{Access: "read", Scope: "upstream"}, "alice", 0); err != nil {
		t.Fatal(err)
	}
	if resp := do(t, browser, http.MethodPost, base+"/admin/sync", "", "", nil); resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("sync after approve: %d %s", resp.StatusCode, body)
	} else {
		_ = resp.Body.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp := do(t, browser, http.MethodGet, base+"/admin/status", "", "", nil)
		var st struct {
			Sync struct {
				State            string            `json:"state"`
				DesiredRevisions map[string]string `json:"desiredRevisions"`
				Replicas         []struct {
					AppliedRevisions map[string]string `json:"appliedRevisions"`
				} `json:"replicas"`
			} `json:"sync"`
		}
		decode(t, resp, &st)
		if st.Sync.State == "synced" && len(st.Sync.Replicas) > 0 &&
			st.Sync.DesiredRevisions["capabilities"] != "" &&
			st.Sync.Replicas[0].AppliedRevisions["capabilities"] == st.Sync.DesiredRevisions["capabilities"] &&
			st.Sync.Replicas[0].AppliedRevisions["capabilities"] != "1" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for sync after approve, state=%q", st.Sync.State)
		}
		time.Sleep(20 * time.Millisecond)
	}

	mcpWorks := func(access string) bool {
		t.Helper()
		session, err := mcp.NewClient(&mcp.Implementation{Name: "claude-code", Version: "1"}, nil).Connect(t.Context(),
			&mcp.StreamableClientTransport{Endpoint: base + "/mcp", HTTPClient: &http.Client{Transport: bearer{access}}, MaxRetries: -1}, nil)
		if err != nil {
			return false
		}
		defer session.Close()
		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "dev.pods_list", Arguments: map[string]any{}})
		if err != nil || res.IsError {
			t.Logf("mcpWorks(%q): err=%v res=%+v", access, err, res)
		}
		return err == nil && !res.IsError
	}
	if !mcpWorks(first.AccessToken) {
		t.Fatal("access token does not reach /mcp")
	}
	auditLog, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if !strings.Contains(string(auditLog), `"agent":"oauth:Claude Code"`) || !strings.Contains(string(auditLog), `"tool":"oauth_token"`) {
		t.Errorf("audit lacks the OAuth client or the token event")
	}

	// Refresh rotates; presenting the old refresh token again revokes the
	// whole authorization, including the newest access token.
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first.RefreshToken}, "client_id": {client.ClientID}}
	status, second := token(refresh)
	if status != http.StatusOK || second.RefreshToken == first.RefreshToken || !mcpWorks(second.AccessToken) {
		t.Fatalf("refresh: %d %+v", status, second)
	}
	if status, out := token(refresh); status != http.StatusBadRequest || out.Error != "invalid_grant" {
		t.Fatalf("replay: %d %+v", status, out)
	}
	if mcpWorks(second.AccessToken) {
		t.Fatal("replay did not revoke the authorization")
	}
	if status, _ := token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {second.RefreshToken}, "client_id": {client.ClientID}}); status == http.StatusOK {
		t.Fatal("revoked family still refreshes")
	}

	// The account page lists the live authorization and revokes it.
	query = authorize(verifier, "again")
	exchange.Set("code", codeFor(query))
	_, third := token(exchange)
	var sessions struct {
		Sessions []struct {
			ID         string `json:"id"`
			ClientName string `json:"clientName"`
		} `json:"sessions"`
	}
	decode(t, do(t, browser, http.MethodGet, base+"/account/oauth", "", "", nil), &sessions)
	if len(sessions.Sessions) != 1 || sessions.Sessions[0].ClientName != "Claude Code" {
		t.Fatalf("sessions: %+v", sessions)
	}
	expect(t, do(t, browser, http.MethodPost, base+"/account/oauth/"+sessions.Sessions[0].ID+"/revoke", "application/json", `{}`, nil), http.StatusNoContent)
	if mcpWorks(third.AccessToken) {
		t.Fatal("revoked authorization still works")
	}

	// Disabling the account ends its tokens at once.
	exchange.Set("code", codeFor(authorize(verifier, "last")))
	_, fourth := token(exchange)
	if !mcpWorks(fourth.AccessToken) {
		t.Fatal("fresh authorization does not work")
	}
	alice, err := users.Get(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := users.Update(t.Context(), "alice", alice.AccountProfile, true); err != nil {
		t.Fatal(err)
	}
	if mcpWorks(fourth.AccessToken) {
		t.Fatal("disabled account's access token still works")
	}
	if status, _ := token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {fourth.RefreshToken}, "client_id": {client.ClientID}}); status == http.StatusOK {
		t.Fatal("disabled account still refreshes")
	}
}

type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

func waitReady(t *testing.T, base string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/readyz", nil)
		if err == nil {
			if resp, err := http.DefaultClient.Do(req); err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("gateway not ready")
}

func do(t *testing.T, client *http.Client, method, target, contentType, body string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	return resp
}

func decode(t *testing.T, resp *http.Response, out any) {
	t.Helper()
	raw, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("%s: %v: %s", resp.Request.URL.Path, err, raw)
	}
}

func expect(t *testing.T, resp *http.Response, status int) {
	t.Helper()
	if resp.StatusCode != status {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("%s %s: %d, want %d: %s", resp.Request.Method, resp.Request.URL.Path, resp.StatusCode, status, raw)
	}
}
