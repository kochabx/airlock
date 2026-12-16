package admin_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json/v2"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/storage/planstore"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func catalog(t testing.TB) *exports.Catalog {
	schema := map[string]any{"type": "object", "additionalProperties": false}
	c, err := exports.Compile(exports.Spec{
		Upstreams: map[string]bool{"k8s": true},
		Tools: []exports.Tool{
			{Name: "k8s.read", Description: "Read.", Upstream: "k8s", Tool: "read", Access: "read", InputSchema: schema},
			{Name: "k8s.admin", Description: "Admin only.", Upstream: "k8s", Tool: "admin", Access: "read", InputSchema: schema},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AssignRoles(func(b exports.Binding) []string {
		if b.Meta.Name == "k8s.admin" {
			return []string{"sre"}
		}
		return []string{"reader", "sre"}
	}); err != nil {
		t.Fatal(err)
	}
	return c
}

// echoPipeline resolves capabilities and returns who called.
func echoPipeline(c *exports.Catalog) *broker.Pipeline {
	terminal := func(_ context.Context, call *broker.Call) (*broker.Result, error) {
		return &broker.Result{Data: map[string]any{"subject": call.Principal.Subject, "tenant": call.Principal.Tenant}, Trusted: true}, nil
	}
	return broker.NewPipeline(terminal, exports.Middleware(func(context.Context) exports.View { return c }))
}

func connect(t testing.TB, handler http.Handler, token string) *mcp.ClientSession {
	t.Helper()
	return connectMCP(t, handler, token, nil)
}

func connectMCP(t testing.TB, handler http.Handler, token string, opts *mcp.ClientSessionOptions) *mcp.ClientSession {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		r.Header.Set("Authorization", "Bearer "+token)
		return http.DefaultTransport.RoundTrip(r)
	})}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: client, DisableStandaloneSSE: true}, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPerPrincipalViewsAndIdentity(t *testing.T) {
	c := catalog(t)
	server := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, broker.Principal{}, false, nil)
	tokens := Tokens{
		"dev-token": {Subject: "dev", Agent: "a", Tenant: "orders", Roles: []string{"reader"}},
		"sre-token": {Subject: "oncall", Agent: "a", Tenant: "infra", Roles: []string{"sre"}},
	}
	handler := HTTP{Agent: tokens, Server: server.MCP}.Handler()
	names := func(session *mcp.ClientSession) []string {
		list, err := session.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, tool := range list.Tools {
			out = append(out, tool.Name)
		}
		slices.Sort(out)
		return out
	}
	dev, sre := connect(t, handler, "dev-token"), connect(t, handler, "sre-token")
	if got := names(dev); !slices.Equal(got, []string{"k8s.read"}) {
		t.Fatalf("dev sees %v", got)
	}
	if got := names(sre); !slices.Equal(got, []string{"k8s.admin", "k8s.read"}) {
		t.Fatalf("sre sees %v", got)
	}
	result, err := dev.CallTool(t.Context(), &mcp.CallToolParams{Name: "k8s.admin", Arguments: map[string]any{}})
	if err != nil || !result.IsError {
		t.Fatalf("dev called a hidden tool: %v %v", result, err)
	}
	result, err = sre.CallTool(t.Context(), &mcp.CallToolParams{Name: "k8s.admin", Arguments: map[string]any{}})
	if err != nil || result.IsError || result.StructuredContent.(map[string]any)["tenant"] != "infra" {
		t.Fatalf("identity not isolated per request: %+v %v", result, err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer wrong")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated request got %d", w.Code)
	}
}

func TestReviewEndpoints(t *testing.T) {
	ps := planstore.NewMemory()
	create := func(quorum int) plans.Plan {
		plan, err := ps.Create(t.Context(), plans.Plan{Owner: "agent", NeedsApproval: true, Quorum: quorum, Expires: time.Now().Add(time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	plan, rejected, urgent := create(2), create(1), create(3)
	reviewers := Tokens{
		"alice": {Subject: "alice", Roles: []string{"sre"}, SystemRoles: []string{iam.RoleApprover}},
		"bob":   {Subject: "bob", Roles: []string{"sre"}, SystemRoles: []string{"break-glass", iam.RoleApprover}},
		"agent": {Subject: "agent"},
	}
	serve := HTTP{Agent: Tokens{"agent-token": {Subject: "agent"}}, Reviewer: reviewers, Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil), Plans: approval.Desk{Store: ps, TOTP: approval.InsecureAcceptAnyTOTP()}, Audit: &audit.JSONL{Writer: io.Discard}}.Handler()
	do := func(token, method, path, body string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.ContentLength = int64(len(body))
		}
		w := httptest.NewRecorder()
		serve.ServeHTTP(w, req)
		return w.Code
	}
	for _, tc := range []struct {
		token, method, path, body string
		status                    int
	}{
		{"agent-token", "POST", "/approvals/" + plan.ID, "", http.StatusUnauthorized},
		{"agent", "POST", "/approvals/" + plan.ID, "", http.StatusUnauthorized},
		{"alice", "POST", "/approvals/" + plan.ID, "", http.StatusNoContent},
		{"alice", "POST", "/approvals/" + plan.ID, "", http.StatusConflict},
		{"bob", "POST", "/approvals/" + plan.ID, "", http.StatusNoContent},
		{"alice", "POST", "/approvals/" + rejected.ID + "/reject", "", http.StatusNoContent},
		{"alice", "POST", "/approvals/" + urgent.ID + "/break-glass", `{"reason":"outage"}`, http.StatusForbidden},
		{"bob", "POST", "/approvals/" + urgent.ID + "/break-glass", `{"reason":"outage"}`, http.StatusNoContent},
		{"bob", "GET", "/approvals/" + plan.ID, "", http.StatusOK},
	} {
		if got := do(tc.token, tc.method, tc.path, tc.body); got != tc.status {
			t.Errorf("%s %s as %s: got %d want %d", tc.method, tc.path, tc.token, got, tc.status)
		}
	}
	if got, _ := ps.Get(t.Context(), plan.ID); got.State != plans.Approved || len(got.Approvals) != 2 {
		t.Fatalf("quorum approval not saved: %+v", got)
	}
}

func TestOIDCAndCertificates(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, map[string]any{"keys": []any{map[string]any{
			"kid": "k1", "kty": "RSA", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	defer jwks.Close()
	o := &OIDC{Issuer: "https://idp.example", Audience: "airlock", JWKSURL: jwks.URL,
		Groups: map[string]GroupGrant{"ops": {Roles: []string{"sre"}, Tenant: "orders", Environments: []string{"staging"}}}}
	sign := func(claims jwt.MapClaims, k *rsa.PrivateKey) string {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = "k1"
		raw, err := token.SignedString(k)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	good := jwt.MapClaims{"iss": "https://idp.example", "aud": "airlock", "sub": "u1", "azp": "ide", "groups": []any{"ops"}, "exp": time.Now().Add(time.Hour).Unix()}
	p, err := o.Authenticate(t.Context(), sign(good, key), nil)
	if err != nil || p.Subject != "u1" || p.Tenant != "orders" || !slices.Equal(p.Roles, []string{"sre"}) || p.Environment != "staging" {
		t.Fatalf("claims not mapped: %+v %v", p, err)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	expired := jwt.MapClaims{"iss": "https://idp.example", "aud": "airlock", "sub": "u1", "exp": time.Now().Add(-time.Hour).Unix()}
	wrongAud := jwt.MapClaims{"iss": "https://idp.example", "aud": "other", "sub": "u1", "exp": time.Now().Add(time.Hour).Unix()}
	for name, raw := range map[string]string{"forged": sign(good, other), "expired": sign(expired, key), "audience": sign(wrongAud, key), "garbage": "a.b.c"} {
		if _, err := o.Authenticate(t.Context(), raw, nil); err == nil {
			t.Errorf("%s token accepted", name)
		}
	}
	none := jwt.NewWithClaims(jwt.SigningMethodNone, good)
	raw, _ := none.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if _, err := o.Authenticate(t.Context(), raw, nil); err == nil {
		t.Fatal("alg=none accepted")
	}
}

// TestToolSearch: with search on, tools/list carries only the always-listed
// tools and the meta tools; search finds only tools the caller may use, and
// call_tool runs them through the pipeline like a direct call.
func TestToolSearch(t *testing.T) {
	c := catalog(t)
	server := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, broker.Principal{}, false, nil)
	server.Search = &ToolSearch{AlwaysList: []string{"k8s.re*"}}
	server.Sync(nil)
	tokens := Tokens{
		"dev-token": {Subject: "dev", Tenant: "orders", Roles: []string{"reader"}},
		"sre-token": {Subject: "oncall", Tenant: "infra", Roles: []string{"sre"}},
	}
	handler := HTTP{Agent: tokens, Server: server.MCP}.Handler()
	dev, sre := connect(t, handler, "dev-token"), connect(t, handler, "sre-token")
	list, err := sre.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{CallToolTool, SearchToolsTool, "k8s.read"}) {
		t.Fatalf("listed %v", names)
	}
	search := func(s *mcp.ClientSession, query string) []string {
		t.Helper()
		r, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: SearchToolsTool, Arguments: map[string]any{"query": query}})
		if err != nil || r.IsError {
			t.Fatalf("search: %+v %v", r, err)
		}
		var out []string
		for _, hit := range r.StructuredContent.(map[string]any)["tools"].([]any) {
			out = append(out, hit.(map[string]any)["name"].(string))
		}
		return out
	}
	if got := search(sre, "admin"); !slices.Equal(got, []string{"k8s.admin"}) {
		t.Fatalf("sre search: %v", got)
	}
	if got := search(dev, "admin"); len(got) != 0 {
		t.Fatalf("search leaked a hidden tool: %v", got)
	}
	call := func(s *mcp.ClientSession, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		r, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: CallToolTool, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := call(sre, map[string]any{"name": "k8s.admin", "arguments": map[string]any{}}); r.IsError || r.StructuredContent.(map[string]any)["tenant"] != "infra" {
		t.Fatalf("proxied call: %+v", r)
	}
	if r := call(dev, map[string]any{"name": "k8s.admin"}); !r.IsError {
		t.Fatal("call_tool bypassed role filtering")
	}
	if r := call(sre, map[string]any{"name": CallToolTool, "arguments": map[string]any{"name": "k8s.read"}}); !r.IsError {
		t.Fatal("nested gateway call accepted")
	}
	// Unlisted tools still answer direct calls.
	if r, err := sre.CallTool(t.Context(), &mcp.CallToolParams{Name: "k8s.admin", Arguments: map[string]any{}}); err != nil || r.IsError {
		t.Fatalf("direct call: %+v %v", r, err)
	}
}
