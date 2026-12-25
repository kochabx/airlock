package admin_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/dataplane/binding"

	"github.com/kochabx/airlock/internal/storage/memstore"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestAccessLogSkipsSuccessfulHealthProbes(t *testing.T) {
	var logs bytes.Buffer
	var readyErr error
	h := HTTP{
		Logger: slog.New(slog.NewJSONHandler(&logs, nil)),
		Ready:  func(context.Context) error { return readyErr },
	}
	handler := h.DataHandler()
	for _, path := range []string{"/healthz", "/readyz"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK || logs.Len() != 0 {
			t.Fatalf("%s: status = %d, logs = %q", path, w.Code, logs.String())
		}
	}

	readyErr = errors.New("dependency unavailable")
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/readyz", nil))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/unknown", nil))
	if output := logs.String(); !strings.Contains(output, `"route":"/readyz","status":503`) ||
		!strings.Contains(output, `"status":404`) {
		t.Fatalf("expected failed readiness and unmatched request logs, got %q", output)
	}
}

type fakeAdmin struct{ fail bool }

func (fakeAdmin) Snapshot(context.Context) map[string]any { return map[string]any{"version": "v1"} }
func (fakeAdmin) Status(context.Context) any              { return map[string]any{"upstreams": []any{}} }
func (a fakeAdmin) ResumeUpstream(_ context.Context, server string) error {
	if server != "k8s" {
		return fmt.Errorf("%w: %s", broker.ErrUnknownUpstream, server)
	}
	return nil
}

func (a fakeAdmin) Sync(_ context.Context, wait bool) (string, controlplane.SyncStatus, error) {
	if !wait {
		return "", controlplane.SyncStatus{State: controlplane.SyncPending}, nil
	}
	if a.fail {
		return "", controlplane.SyncStatus{}, errors.New("open /etc/airlock/binding.yaml: secret path detail")
	}
	return "v2", controlplane.SyncStatus{}, nil
}

func ginHandler(t *testing.T, ps plans.Store, admin AdminAPI) http.Handler {
	return HTTP{
		Agent:     Tokens{"agent-token": {Subject: "agent"}},
		Reviewer:  Tokens{"alice": {Subject: "alice", Roles: []string{"sre"}, SystemRoles: []string{iam.RoleApprover}}, "bob": {Subject: "bob", SystemRoles: []string{"break-glass", iam.RoleApprover}}},
		AdminAuth: Tokens{"admin-token": {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}},
		Admin:     admin,
		Server:    mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Plans:     approval.Desk{Store: ps, TOTP: approval.InsecureAcceptAnyTOTP()}, Audit: &audit.JSONL{Writer: io.Discard},
		Limits: RateLimits{Review: 1000, Admin: 1000},
	}.Handler()
}

func send(h http.Handler, token, method, path, body string, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestShouldBindContracts(t *testing.T) {
	ps := memstore.NewPlanStore()
	plan, _ := ps.Create(t.Context(), plans.Plan{Owner: "agent", NeedsApproval: true, Expires: time.Now().Add(time.Minute)})
	unknown, _ := ps.Create(t.Context(), plans.Plan{Owner: "agent", NeedsApproval: true, Expires: time.Now().Add(time.Minute)})
	h := ginHandler(t, ps, fakeAdmin{})
	id := plan.ID
	for _, tc := range []struct {
		name, token, method, path, body string
		status                          int
	}{
		{"malformed id", "alice", "GET", "/approvals/not-a-uuid", "", http.StatusNotFound},
		{"missing plan", "alice", "GET", "/approvals/0190c8a2-5c5e-7cc0-9b5e-2f1c9d1e0a11", "", http.StatusNotFound},
		{"unknown field", "alice", "POST", "/approvals/" + id, `{"reason":"ok","approve_all":true}`, http.StatusBadRequest},
		{"reason too long", "alice", "POST", "/approvals/" + id, `{"reason":"` + strings.Repeat("x", 501) + `"}`, http.StatusBadRequest},
		{"not json", "alice", "POST", "/approvals/" + id, `reason=ok`, http.StatusBadRequest},
		{"break-glass without body", "bob", "POST", "/approvals/" + unknown.ID + "/break-glass", "", http.StatusBadRequest},
		{"break-glass empty reason", "bob", "POST", "/approvals/" + unknown.ID + "/break-glass", `{"reason":""}`, http.StatusBadRequest},
		{"resolve bad state", "alice", "POST", "/approvals/" + id + "/resolve", `{"state":"done"}`, http.StatusBadRequest},
		{"approve with empty body", "alice", "POST", "/approvals/" + id, "", http.StatusNoContent},
		{"view", "alice", "GET", "/approvals/" + id, "", http.StatusOK},
		{"wrong method", "alice", "DELETE", "/approvals/" + id, "", http.StatusMethodNotAllowed},
	} {
		w := send(h, tc.token, tc.method, tc.path, tc.body)
		if w.Code != tc.status {
			t.Errorf("%s: got %d want %d (%s)", tc.name, w.Code, tc.status, w.Body)
			continue
		}
		if tc.status == http.StatusBadRequest {
			var body map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["error"] != "invalid_request" {
				t.Errorf("%s: unexpected error body %s", tc.name, w.Body)
			}
			for _, leak := range []string{"ReviewActionRequest", "BreakGlassRequest", "Field validation", "json:", "unknown member"} {
				if strings.Contains(w.Body.String(), leak) {
					t.Errorf("%s: response leaks %q: %s", tc.name, leak, w.Body)
				}
			}
		}
	}
	if w := send(h, "alice", "GET", "/approvals/"+id, ""); w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("review response cacheable")
	}
}

func TestCrossOriginAndRateLimit(t *testing.T) {
	ps := memstore.NewPlanStore()
	plan, _ := ps.Create(t.Context(), plans.Plan{Owner: "agent", NeedsApproval: true, Expires: time.Now().Add(time.Minute)})
	h := ginHandler(t, ps, fakeAdmin{})
	if w := send(h, "alice", "POST", "/approvals/"+plan.ID, "", "Sec-Fetch-Site", "cross-site"); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site approval got %d", w.Code)
	}
	if got, _ := ps.Get(t.Context(), plan.ID); got.State != plans.Planned {
		t.Fatal("cross-site request changed the plan")
	}
	limited := HTTP{Reviewer: Tokens{"alice": {Subject: "alice", SystemRoles: []string{iam.RoleApprover}}}, Plans: approval.Desk{Store: ps, TOTP: approval.InsecureAcceptAnyTOTP()}, Audit: &audit.JSONL{Writer: io.Discard}, Limits: RateLimits{Review: 1}}.Handler()
	codes := map[int]int{}
	for range 5 {
		codes[send(limited, "alice", "GET", "/approvals/"+plan.ID, "").Code]++
	}
	if codes[http.StatusTooManyRequests] == 0 {
		t.Fatalf("no request was rate limited: %v", codes)
	}
}

func TestAdminRoutes(t *testing.T) {
	ps := memstore.NewPlanStore()
	ok := ginHandler(t, ps, fakeAdmin{})
	if w := send(ok, "alice", "POST", "/admin/sync", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("reviewer reached admin: %d", w.Code)
	}
	if w := send(ok, "admin-token", "POST", "/admin/sync", ""); w.Code != http.StatusAccepted || w.Header().Get("X-Airlock-Sync") != "pending" {
		t.Fatalf("async sync: %d %s", w.Code, w.Body)
	}
	if w := send(ok, "admin-token", "POST", "/admin/sync?wait=true", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "v2") {
		t.Fatalf("reload: %d %s", w.Code, w.Body)
	}
	if w := send(ok, "admin-token", "POST", "/admin/upstreams/k8s/resume", ""); w.Code != http.StatusNoContent {
		t.Fatalf("resume: %d %s", w.Code, w.Body)
	}
	if w := send(ok, "admin-token", "POST", "/admin/upstreams/nope/resume", ""); w.Code != http.StatusNotFound {
		t.Fatalf("resume of unknown upstream: %d", w.Code)
	}
	failing := ginHandler(t, ps, fakeAdmin{fail: true})
	w := send(failing, "admin-token", "POST", "/admin/sync?wait=true", "")
	if w.Code != http.StatusUnprocessableEntity || strings.Contains(w.Body.String(), "/etc/airlock") {
		t.Fatalf("reload failure leaked details or wrong status: %d %s", w.Code, w.Body)
	}
}

func TestSessionHeaderScopesPseudonymSessions(t *testing.T) {
	c := catalog(t)
	seen := make(chan string, 4)
	terminal := func(_ context.Context, call *broker.Call) (*broker.Result, error) {
		seen <- call.Principal.SessionID
		return &broker.Result{Data: map[string]any{}, Trusted: true}, nil
	}
	pipeline := broker.NewPipeline(terminal, binding.Middleware(func(context.Context) binding.View { return c }))
	server := NewServer(pipeline, func() broker.CapabilityIndex { return c }, broker.Principal{}, false, nil)
	h := HTTP{Agent: Tokens{"t": {Subject: "dev", Roles: []string{"reader"}}}, Server: server.MCP}.Handler()
	call := func(session string) string {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"k8s.read","arguments":{}}}`
		headers := []string{"Accept", "application/json, text/event-stream", "Mcp-Protocol-Version", "2025-06-18"}
		if session != "" {
			headers = append(headers, SessionHeader, session)
		}
		if w := send(h, "t", "POST", "/mcp", body, headers...); w.Code != http.StatusOK {
			t.Fatalf("mcp call: %d %s", w.Code, w.Body)
		}
		return <-seen
	}
	a, b := call("triage-session-1"), call("triage-session-1")
	if a != b || a != "dev/triage-session-1" {
		t.Fatalf("session header not honoured: %q %q", a, b)
	}
	if x, y := call(""), call(""); x == y || !strings.HasPrefix(x, "dev/request-") {
		t.Fatalf("requests without a session header shared one: %q %q", x, y)
	}
	if bad := call("../../other"); !strings.HasPrefix(bad, "dev/request-") {
		t.Fatalf("invalid session header accepted: %q", bad)
	}
}

func TestListPlansQuery(t *testing.T) {
	ps := memstore.NewPlanStore()
	for _, tool := range []string{"k8s.scale", "k8s.scale", "awx.deploy"} {
		_, _ = ps.Create(t.Context(), plans.Plan{Owner: "agent", Tool: tool, NeedsApproval: true, Expires: time.Now().Add(time.Minute)})
	}
	h := ginHandler(t, ps, fakeAdmin{})
	list := func(query string) (int, []map[string]any) {
		w := send(h, "alice", "GET", "/approvals"+query, "")
		var body struct {
			Plans []map[string]any `json:"plans"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body.Plans
	}
	if code, got := list("?state=planned&tool=k8s.scale"); code != http.StatusOK || len(got) != 2 {
		t.Fatalf("filtered list: %d %d", code, len(got))
	}
	if code, got := list("?limit=1"); code != http.StatusOK || len(got) != 1 {
		t.Fatalf("limit not applied: %d %d", code, len(got))
	}
	if code, got := list("?state=approved"); code != http.StatusOK || len(got) != 0 {
		t.Fatalf("empty queue: %d %v", code, got)
	}
	for _, bad := range []string{"?state=done", "?limit=0", "?limit=500", "?limit=abc", "?owner=" + strings.Repeat("x", 200)} {
		if code, _ := list(bad); code != http.StatusBadRequest {
			t.Errorf("%s: got %d", bad, code)
		}
	}
	if w := send(h, "agent-token", "GET", "/approvals", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("agent listed the review queue: %d", w.Code)
	}
}

// TestProtectedResourceMetadata: with a resource configured, /mcp 401s
// point at RFC 9728 metadata naming the authorization server.
func TestProtectedResourceMetadata(t *testing.T) {
	resource := &ProtectedResource{Resource: "https://airlock.example/mcp", AuthorizationServers: []string{"https://idp.example"}, BearerMethods: []string{"header"}}
	h := HTTP{Agent: Tokens{"t": {Subject: "dev"}}, Resource: resource}.Handler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}")))
	if got := w.Header().Get("WWW-Authenticate"); w.Code != http.StatusUnauthorized || got != `Bearer resource_metadata="https://airlock.example/.well-known/oauth-protected-resource/mcp"` {
		t.Fatalf("challenge %d %q", w.Code, got)
	}
	for _, path := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"} {
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		var got map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK || got["resource"] != "https://airlock.example/mcp" || got["authorization_servers"].([]any)[0] != "https://idp.example" {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	// Without a resource nothing is published and the challenge stays bare.
	h = HTTP{Agent: Tokens{"t": {Subject: "dev"}}}.Handler()
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("metadata without resource: %d", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}")))
	if got := w.Header().Get("WWW-Authenticate"); got != "Bearer" {
		t.Fatalf("bare challenge: %q", got)
	}
}

// The admin plane has one budget per principal, however many route groups
// (/admin, /admin/users, /admin/tokens) the requests are spread over.
func TestAdminRateSharedAcrossGroups(t *testing.T) {
	accounts := newAccounts(t)
	h := HTTP{
		AdminAuth: Tokens{"admin-token": {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}},
		Admin:     fakeAdmin{}, Directory: accounts, APITokens: accounts, Security: accounts, Audit: &audit.JSONL{Writer: io.Discard}, Limits: RateLimits{Admin: 1},
	}.Handler()
	codes := map[int]int{}
	for _, path := range []string{"/admin/users", "/admin/tokens", "/admin/users", "/admin/tokens", "/admin/users", "/admin/tokens"} {
		codes[send(h, "admin-token", "GET", path, "").Code]++
	}
	// Burst 4 at 1/s: six quick requests over two groups must hit the limit.
	if codes[http.StatusTooManyRequests] == 0 {
		t.Fatalf("budget not shared across admin groups: %v", codes)
	}
}

func TestAuditorReadOnlyAccess(t *testing.T) {
	accounts := newAccounts(t)
	h := HTTP{
		AdminAuth: Tokens{
			"admin-token":   {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}},
			"auditor-token": {Subject: "aud", SystemRoles: []string{iam.RoleAuditor}},
		},
		Admin:       fakeAdmin{},
		AuditSearch: func(context.Context, AuditQuery) (broker.AuditPage, error) { return broker.AuditPage{}, nil },
		Directory:   accounts, APITokens: accounts, Security: accounts,
		Audit: &audit.JSONL{Writer: io.Discard},
	}.Handler()
	for _, path := range []string{"/admin/status", "/admin/snapshot", "/admin/audit"} {
		if got := send(h, "auditor-token", "GET", path, "").Code; got != http.StatusOK {
			t.Fatalf("auditor GET %s = %d, want 200", path, got)
		}
	}
	for _, tc := range []struct {
		method, path string
	}{
		{"POST", "/admin/sync"},
		{"POST", "/admin/upstreams/k8s/resume"},
		{"GET", "/admin/users"},
		{"GET", "/admin/tokens"},
	} {
		if got := send(h, "auditor-token", tc.method, tc.path, "").Code; got != http.StatusForbidden {
			t.Fatalf("auditor %s %s = %d, want 403", tc.method, tc.path, got)
		}
	}
}
