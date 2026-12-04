package ingress

import (
	"context"
	"encoding/json/v2"
	"io"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
	"testing"

	"airlock/internal/approval"
	"airlock/internal/audit"
	"airlock/internal/broker"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fakeGrants struct{}

func (fakeGrants) RequestGrant(context.Context, broker.GrantRequest, broker.Principal) (string, error) {
	return "g1", nil
}
func (fakeGrants) ApproveGrant(context.Context, string, broker.Principal, string) error { return nil }
func (fakeGrants) RevokeGrant(context.Context, string, broker.Principal) error          { return nil }
func (fakeGrants) ListGrants(context.Context) ([]any, error)                            { return nil, nil }
func (fakeGrants) WithdrawGrant(context.Context, string, broker.Principal) error        { return nil }
func (fakeGrants) MyGrants(context.Context, broker.Principal) ([]any, error)            { return nil, nil }
func (fakeGrants) GrantOptions(_ context.Context, p broker.Principal) (broker.GrantOptions, error) {
	return broker.GrantOptions{Subject: p.Subject, Environments: []string{"staging"}}, nil
}

func consoleHandler(t *testing.T, ui bool, search func(context.Context, AuditQuery) ([]any, error)) http.Handler {
	return HTTP{
		Accounts:  newAccounts(t),
		Requester: Tokens{"alice": {Subject: "alice"}},
		Agent:     Tokens{"agent-token": {Subject: "agent"}},
		Reviewer:  Tokens{"alice": {Subject: "alice", Roles: []string{"sre", broker.RoleApprover}}},
		AdminAuth: Tokens{"admin-token": {Subject: "admin", Roles: []string{broker.RoleAdmin}}},
		Admin:     fakeAdmin{}, Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Plans: approval.Desk{Store: approval.NewMemory()}, Grants: fakeGrants{}, Audit: &audit.JSONL{Writer: io.Discard},
		Limits: RateLimits{Review: 1000, Admin: 1000}, UI: ui, AuditSearch: search,
	}.Handler()
}

func TestUIDisabledByDefault(t *testing.T) {
	h := consoleHandler(t, false, nil)
	for _, path := range []string{"/ui", "/ui/", "/ui/js/main.js"} {
		if w := send(h, "", "GET", path, ""); w.Code != http.StatusNotFound {
			t.Errorf("%s without --ui: %d", path, w.Code)
		}
	}
	if w := send(h, "admin-token", "GET", "/admin/audit", ""); w.Code != http.StatusNotFound {
		t.Errorf("audit route without a searcher: %d", w.Code)
	}
}

func TestUIServesWithStrictHeaders(t *testing.T) {
	h := consoleHandler(t, true, nil)
	if w := send(h, "", "GET", "/ui", ""); w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/ui/" {
		t.Fatalf("/ui redirect: %d %q", w.Code, w.Header().Get("Location"))
	}
	for path, kind := range map[string]string{"/ui/": "text/html", "/ui/index.html": "text/html", "/ui/js/main.js": "javascript", "/ui/js/core.js": "javascript", "/ui/app.css": "text/css"} {
		w := send(h, "", "GET", path, "")
		if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Type"), kind) {
			t.Fatalf("%s: %d %q", path, w.Code, w.Header().Get("Content-Type"))
		}
		csp := w.Header().Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "frame-ancestors 'none'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s CSP lacks %q: %s", path, want, csp)
			}
		}
		if strings.Contains(csp, "unsafe") || strings.Contains(csp, "http") {
			t.Errorf("%s CSP too loose: %s", path, csp)
		}
		if w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s security headers: %v", path, w.Header())
		}
	}
	for _, path := range []string{"/ui/missing.js", "/ui/../http.go", "/ui/%2e%2e/http.go"} {
		if w := send(h, "", "GET", path, ""); w.Code != http.StatusNotFound && w.Code != http.StatusMovedPermanently {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	if w := send(h, "", "POST", "/ui/", ""); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /ui/: %d", w.Code)
	}
	// Static assets carry no data; the APIs behind them still need tokens.
	if w := send(h, "", "GET", "/admin/status", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("admin API without token: %d", w.Code)
	}
}

// TestUIAssetsSelfContained: no inline script or style, no event handler
// attributes, no external origins and no innerHTML sinks.
func TestUIAssetsSelfContained(t *testing.T) {
	static, _ := fs.Sub(uiFiles, "ui")
	inline := regexp.MustCompile(`(?i)<script(?:\s[^>]*)?>\s*[^<\s]|<style|\sstyle\s*=|\son[a-z]+\s*=|javascript:`)
	external := regexp.MustCompile(`(?i)(?:https?:)?//[a-z0-9.-]+\.[a-z]{2,}`)
	err := fs.WalkDir(static, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := fs.ReadFile(static, name)
		if err != nil {
			return err
		}
		text := string(raw)
		if strings.HasSuffix(name, ".html") {
			if m := inline.FindString(text); m != "" {
				t.Errorf("%s has inline code: %q", name, m)
			}
		}
		// The SVG namespace is an XML identifier for createElementNS, never fetched.
		if m := external.FindString(strings.ReplaceAll(text, `"http://www.w3.org/2000/svg"`, "")); m != "" && !strings.Contains(text, "k8s-mcp.prod.svc") {
			t.Errorf("%s references an external origin: %q", name, m)
		}
		for _, sink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "localStorage", "document.cookie"} {
			if strings.Contains(text, sink) {
				t.Errorf("%s uses %s", name, sink)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestUICallsOnlyAuthenticatedRoutes: every API path the console uses
// exists and rejects calls without a token.
func TestUICallsOnlyAuthenticatedRoutes(t *testing.T) {
	h := consoleHandler(t, true, func(context.Context, AuditQuery) ([]any, error) { return nil, nil })
	paths := regexp.MustCompile(`"(/(?:approvals|grants|admin)[^"?]*)`).FindAllStringSubmatch(consoleScript(t), -1)
	if len(paths) < 6 {
		t.Fatalf("console API paths not found: %v", paths)
	}
	for _, m := range paths {
		path := strings.TrimSuffix(m[1], "/") + "/"
		path = strings.ReplaceAll(path, "//", "/")
		if strings.HasSuffix(path, "/approvals/") || strings.HasSuffix(path, "/grants/") || strings.HasSuffix(path, "/upstreams/") {
			continue // prefix completed with an id at runtime
		}
		path = strings.TrimSuffix(path, "/")
		for _, method := range []string{"GET", "POST"} {
			w := send(h, "", method, path, "{}")
			if w.Code != http.StatusUnauthorized && w.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s without token: %d", method, path, w.Code)
			}
		}
	}
}

func TestAdminAuditSearch(t *testing.T) {
	var seen AuditQuery
	h := consoleHandler(t, true, func(_ context.Context, q AuditQuery) ([]any, error) {
		seen = q
		return []any{map[string]any{"trace_id": "t-1", "tool": "k8s.scale"}}, nil
	})
	if w := send(h, "", "GET", "/admin/audit", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("audit without token: %d", w.Code)
	}
	if w := send(h, "alice", "GET", "/admin/audit", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("audit with a reviewer token: %d", w.Code)
	}
	if w := send(h, "admin-token", "GET", "/admin/audit?limit=9999", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("oversized limit: %d", w.Code)
	}
	w := send(h, "admin-token", "GET", "/admin/audit?traceId=t-1&tool=k8s.scale&subject=sre-bot&outcome=denied", "")
	var body struct {
		Events []map[string]any `json:"events"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body.Events) != 1 {
		t.Fatalf("audit search: %d %s", w.Code, w.Body)
	}
	if seen != (AuditQuery{TraceID: "t-1", Tool: "k8s.scale", Subject: "sre-bot", Outcome: "denied", Limit: 100}) {
		t.Fatalf("query not bound: %+v", seen)
	}
	unsearchable := consoleHandler(t, true, func(context.Context, AuditQuery) ([]any, error) { return nil, ErrAuditUnsearchable })
	if w := send(unsearchable, "admin-token", "GET", "/admin/audit", ""); w.Code != http.StatusNotImplemented {
		t.Fatalf("unsearchable audit: %d", w.Code)
	}
}

// consoleScript is every console module concatenated, for tests that check
// what the console calls or wires up.
func consoleScript(t *testing.T) string {
	t.Helper()
	names, err := fs.Glob(uiFiles, "ui/js/*.js")
	if err != nil || len(names) == 0 {
		t.Fatalf("console modules: %v %v", names, err)
	}
	var b strings.Builder
	for _, name := range names {
		data, err := fs.ReadFile(uiFiles, name)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	return b.String()
}

func TestConsolePageIncludesEveryView(t *testing.T) {
	page, err := consolePage()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(page), "<!-- include") {
		t.Fatal("unresolved include left in the console page")
	}
	views, _ := fs.Glob(uiFiles, "ui/views/*.html")
	if len(views) == 0 {
		t.Fatal("no views embedded")
	}
	for _, v := range views {
		id := strings.TrimSuffix(path.Base(v), ".html")
		if !strings.Contains(string(page), `<section id="`+id+`"`) {
			t.Errorf("view %s missing from the console page", id)
		}
	}
}
