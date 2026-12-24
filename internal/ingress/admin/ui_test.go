package admin_test

import (
	"context"
	"encoding/json/v2"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/console"
	"github.com/kochabx/airlock/internal/ingress/ui"
	"github.com/kochabx/airlock/internal/oauth"

	"github.com/kochabx/airlock/internal/storage/memstore"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fakeGrants struct{}

func (fakeGrants) RequestGrant(context.Context, broker.GrantRequest, broker.Principal) (string, error) {
	return "g1", nil
}
func (fakeGrants) ApproveGrant(context.Context, string, broker.Principal, string) error { return nil }
func (fakeGrants) RevokeGrant(context.Context, string, broker.Principal) error          { return nil }
func (fakeGrants) ListGrants(context.Context) ([]broker.GrantView, error)               { return nil, nil }
func (fakeGrants) WithdrawGrant(context.Context, string, broker.Principal) error        { return nil }
func (fakeGrants) MyGrants(context.Context, broker.Principal) ([]broker.GrantView, error) {
	return nil, nil
}
func (fakeGrants) GrantOptions(_ context.Context, p broker.Principal) (broker.GrantOptions, error) {
	return broker.GrantOptions{Subject: p.Subject}, nil
}

type fakeExports struct{}

func (fakeExports) ListExports(context.Context, string) ([]controlplane.ToolReview, error) {
	return nil, nil
}
func (fakeExports) ApproveExport(context.Context, string, broker.Principal, string) (controlplane.ToolReview, error) {
	return controlplane.ToolReview{}, nil
}
func (fakeExports) ApproveExports(context.Context, []string, broker.Principal, string) (controlplane.ReviewBatch, error) {
	return controlplane.ReviewBatch{}, nil
}
func (fakeExports) RejectExport(context.Context, string, broker.Principal) (controlplane.ToolReview, error) {
	return controlplane.ToolReview{}, nil
}

func consoleHandler(t *testing.T, ui bool, search func(context.Context, AuditQuery) (broker.AuditPage, error)) http.Handler {
	accounts := newAccounts(t)
	return HTTP{
		Directory: accounts, APITokens: accounts, Security: accounts,
		Requester: Tokens{"alice": {Subject: "alice"}},
		Agent:     Tokens{"agent-token": {Subject: "agent"}},
		Reviewer:  Tokens{"alice": {Subject: "alice", Roles: []string{"sre"}, SystemRoles: []string{iam.RoleApprover}}},
		AdminAuth: Tokens{"admin-token": {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}},
		Admin:     fakeAdmin{}, Upstreams: fakeUpstreams{}, Roles: struct{ RoleManager }{}, ExportsConfig: fakeExportsConfig{}, Governance: fakeGovernance{}, Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Plans: approval.Desk{Store: memstore.NewPlanStore(), TOTP: approval.InsecureAcceptAnyTOTP()}, Grants: fakeGrants{}, Exports: fakeExports{}, Audit: &audit.JSONL{Writer: io.Discard},
		Limits: RateLimits{Review: 1000, Admin: 1000}, UI: ui, AuditSearch: search,
		AuditSummary: func(context.Context, time.Time, time.Time, int) (broker.AuditSummary, error) { return broker.AuditSummary{}, nil },
		OAuth:        &oauth.Server{},
	}.Handler()
}

func TestUIDisabledByDefault(t *testing.T) {
	h := consoleHandler(t, false, nil)
	for _, path := range []string{"/ui", "/ui/", "/ui/assets/index.js"} {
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
	paths := map[string]string{"/ui/": "text/html", "/ui/index.html": "text/html"}
	for _, asset := range consoleBundle(t) {
		kind := "javascript"
		switch {
		case strings.HasSuffix(asset, ".css"):
			kind = "text/css"
		case strings.HasSuffix(asset, ".svg"):
			kind = "image/svg+xml"
		}
		paths["/ui/"+asset] = kind
	}
	for path, kind := range paths {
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
		cache := "no-store"
		if strings.HasPrefix(path, "/ui/assets/") {
			cache = "public, max-age=31536000, immutable"
		}
		if w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Cache-Control") != cache {
			t.Errorf("%s security headers: %v", path, w.Header())
		}
	}
	for _, path := range []string{"/ui/missing.js", "/ui/../http.go", "/ui/%2e%2e/http.go", "/ui/.gitkeep"} {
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

// TestUIBuildSelfContained: the built page has no inline script or style,
// no event handler attributes and no external origins; it loads only
// same-origin bundles under /ui/assets/.
func TestUIBuildSelfContained(t *testing.T) {
	requireConsole(t)
	page, err := fs.ReadFile(ui.Dist, "dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	inline := regexp.MustCompile(`(?i)<script(?:\s[^>]*)?>\s*[^<\s]|<style|\sstyle\s*=|\son[a-z]+\s*=|javascript:`)
	if m := inline.FindString(string(page)); m != "" {
		t.Errorf("index.html has inline code: %q", m)
	}
	for _, m := range regexp.MustCompile(`(?i)(?:src|href)="([^"]+)"`).FindAllStringSubmatch(string(page), -1) {
		if !strings.HasPrefix(m[1], "/ui/assets/") {
			t.Errorf("index.html loads %q, not a same-origin bundle", m[1])
		}
	}
}

// TestUISourceAvoidsDangerousSinks scans the shipped console sources: no raw HTML
// sinks, no eval and no persistent browser storage. React escapes all
// rendered text; the bundle is not scanned because React itself names
// these APIs.
func TestUISourceAvoidsDangerousSinks(t *testing.T) {
	sinks := []string{"dangerouslySetInnerHTML", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "localStorage", "document.cookie"}
	origin := regexp.MustCompile(`(?i)https?://[a-z0-9.-]+\.[a-z]{2,}`)
	files := 0
	err := filepath.WalkDir(webSource, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(name, ".ts") && !strings.HasSuffix(name, ".tsx") {
			return err
		}
		if strings.HasSuffix(name, ".test.ts") || strings.HasSuffix(name, ".test.tsx") {
			return nil
		}
		files++
		raw, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		for _, sink := range sinks {
			if strings.Contains(string(raw), sink) {
				t.Errorf("%s uses %s", name, sink)
			}
		}
		if m := origin.FindString(string(raw)); m != "" && !strings.Contains(m, "k8s-mcp.prod.svc") && !strings.Contains(m, "127.0.0.1") {
			t.Errorf("%s references an external origin: %q", name, m)
		}
		return nil
	})
	if err != nil || files < 10 {
		t.Fatalf("console sources: %d files, %v", files, err)
	}
}

// TestUICallsOnlyAuthenticatedRoutes: every API path the console uses
// exists and rejects calls without a token.
func TestUICallsOnlyAuthenticatedRoutes(t *testing.T) {
	h := consoleHandler(t, true, func(context.Context, AuditQuery) (broker.AuditPage, error) { return broker.AuditPage{}, nil })
	paths := regexp.MustCompile("[\"`](/(?:approvals|grants|admin|exports|access|account)[^\"`?$]*)").FindAllStringSubmatch(consoleSource(t), -1)
	if len(paths) < 15 {
		t.Fatalf("console API paths not found: %v", paths)
	}
	for _, m := range paths {
		path := strings.TrimSuffix(m[1], "/") + "/"
		path = strings.ReplaceAll(path, "//", "/")
		if strings.HasSuffix(path, "/approvals/") || strings.HasSuffix(path, "/grants/") || strings.HasSuffix(path, "/upstreams/") ||
			strings.HasSuffix(path, "/exports/") || strings.HasSuffix(path, "/access/") || strings.HasSuffix(path, "/tokens/") ||
			strings.HasSuffix(path, "/users/") || strings.HasSuffix(path, "/assets/") ||
			strings.HasSuffix(path, "/routes/") || strings.HasSuffix(path, "/agents/") || strings.HasSuffix(path, "/composites/") ||
			strings.HasSuffix(path, "/policies/") || strings.HasSuffix(path, "/governance/") || path == "/admin/" {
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
	h := consoleHandler(t, true, func(_ context.Context, q AuditQuery) (broker.AuditPage, error) {
		seen = q
		return broker.AuditPage{
			Events: []broker.AuditEvent{{TraceID: "t-1", Tool: "k8s.scale"}},
			Total:  42,
		}, nil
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
	if w := send(h, "admin-token", "GET", "/admin/audit?offset=-1", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("negative offset: %d", w.Code)
	}
	w := send(h, "admin-token", "GET", "/admin/audit?traceId=t-1&tool=k8s.scale&subject=sre-bot&outcome=denied&offset=20&hidePre=true", "")
	var body struct {
		Events []map[string]any `json:"events"`
		Total  int              `json:"total"`
		Limit  int              `json:"limit"`
		Offset int              `json:"offset"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body.Events) != 1 ||
		body.Total != 42 || body.Limit != 100 || body.Offset != 20 {
		t.Fatalf("audit search: %d %s", w.Code, w.Body)
	}
	if seen != (AuditQuery{TraceID: "t-1", Tool: "k8s.scale", Subject: "sre-bot", Outcome: "denied", Limit: 100, Offset: 20, HidePre: true}) {
		t.Fatalf("query not bound: %+v", seen)
	}
	unsearchable := consoleHandler(t, true, func(context.Context, AuditQuery) (broker.AuditPage, error) { return broker.AuditPage{}, ErrAuditUnsearchable })
	if w := send(unsearchable, "admin-token", "GET", "/admin/audit", ""); w.Code != http.StatusNotImplemented {
		t.Fatalf("unsearchable audit: %d", w.Code)
	}
}

func TestAdminAuditSummary(t *testing.T) {
	accounts := newAccounts(t)
	newHandler := func(fn func(context.Context, time.Time, time.Time, int) (broker.AuditSummary, error)) http.Handler {
		return HTTP{
			Directory: accounts, APITokens: accounts, Security: accounts,
			Requester: Tokens{"alice": {Subject: "alice"}},
			Agent:     Tokens{"agent-token": {Subject: "agent"}},
			Reviewer:  Tokens{"alice": {Subject: "alice", Roles: []string{"sre"}, SystemRoles: []string{iam.RoleApprover}}},
			AdminAuth: Tokens{"admin-token": {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}},
			Admin:     fakeAdmin{}, Upstreams: fakeUpstreams{}, Roles: struct{ RoleManager }{}, ExportsConfig: fakeExportsConfig{}, Governance: fakeGovernance{}, Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
			Plans: approval.Desk{Store: memstore.NewPlanStore(), TOTP: approval.InsecureAcceptAnyTOTP()}, Grants: fakeGrants{}, Exports: fakeExports{}, Audit: &audit.JSONL{Writer: io.Discard},
			Limits: RateLimits{Review: 1000, Admin: 1000}, UI: true, AuditSummary: fn, OAuth: &oauth.Server{},
		}.Handler()
	}

	var seenBuckets int
	var seenSpan time.Duration
	h := newHandler(func(_ context.Context, since, until time.Time, buckets int) (broker.AuditSummary, error) {
		seenBuckets = buckets
		seenSpan = until.Sub(since)
		avg := 150
		return broker.AuditSummary{
			Since:           since,
			Until:           until,
			Requests:        12,
			DLPFindings:     4,
			EstimatedTokens: 980,
			AvgLatencyMs:    &avg,
			Buckets:         make([]broker.AuditSummaryBucket, buckets),
		}, nil
	})

	if w := send(h, "", "GET", "/admin/audit/summary", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("summary without token: %d", w.Code)
	}
	if w := send(h, "alice", "GET", "/admin/audit/summary", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("summary with reviewer token: %d", w.Code)
	}
	if w := send(h, "admin-token", "GET", "/admin/audit/summary?window=99d", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid window: %d", w.Code)
	}
	if w := send(h, "admin-token", "GET", "/admin/audit/summary?buckets=2", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid buckets: %d", w.Code)
	}

	w := send(h, "admin-token", "GET", "/admin/audit/summary?window=6h&buckets=8", "")
	var body broker.AuditSummary
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil {
		t.Fatalf("summary ok: %d %s", w.Code, w.Body)
	}
	if body.Window != "6h" || body.Requests != 12 || body.DLPFindings != 4 || body.EstimatedTokens != 980 || seenBuckets != 8 || seenSpan != 6*time.Hour {
		t.Fatalf("unexpected summary response: %+v buckets=%d span=%v", body, seenBuckets, seenSpan)
	}

	unsearchable := newHandler(func(context.Context, time.Time, time.Time, int) (broker.AuditSummary, error) {
		return broker.AuditSummary{}, ErrAuditUnsearchable
	})
	if w := send(unsearchable, "admin-token", "GET", "/admin/audit/summary", ""); w.Code != http.StatusNotImplemented {
		t.Fatalf("unsearchable summary: %d", w.Code)
	}
}

// webSource is the console's TypeScript source, relative to this package.
const webSource = "../../../web/src"

// consoleSource is every console source file concatenated, for tests that
// check which API routes the console calls.
func consoleSource(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(webSource, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || (strings.HasSuffix(name, ".test.ts") || strings.HasSuffix(name, ".test.tsx")) || !strings.HasSuffix(name, ".ts") && !strings.HasSuffix(name, ".tsx") {
			return err
		}
		raw, err := os.ReadFile(name)
		b.Write(raw)
		b.WriteByte('\n')
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// requireConsole skips a test of the built console when ui/dist holds only
// its placeholder; `make test` sets AIRLOCK_UI_REQUIRED so CI fails instead.
func requireConsole(t *testing.T) {
	t.Helper()
	if console.Assets() != nil {
		return
	}
	if os.Getenv("AIRLOCK_UI_REQUIRED") != "" {
		t.Fatal("console not built: run make ui-build")
	}
	t.Skip("console not built (make ui-build)")
}

// consoleBundle lists the built asset paths relative to /ui/.
func consoleBundle(t *testing.T) []string {
	t.Helper()
	requireConsole(t)
	names, err := fs.Glob(ui.Dist, "dist/assets/*")
	if err != nil || len(names) < 2 {
		t.Fatalf("console bundle: %v %v", names, err)
	}
	for i, n := range names {
		names[i] = strings.TrimPrefix(n, "dist/")
	}
	return names
}
