package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/ingress"
	"github.com/kochabx/airlock/internal/storage/accounts"
)

func TestDynamicUpstreamBusinessRole(t *testing.T) {
	ctx := t.Context()
	t.Setenv("AIRLOCK_TEST_CHILD_MARKER", filepath.Join(t.TempDir(), "closed"))
	cfg := controlplane.Config{
		Environment: "development",
		Storage:     controlplane.Storage{Path: filepath.Join(t.TempDir(), "roles.db")},
		Roles:       map[string]controlplane.Role{"yaml-role": {Enabled: true}},
	}
	gw, err := New(ctx, cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	roleManager := roleAPI{gw}
	admin := broker.Principal{Subject: "admin", StaffRoles: []string{broker.RoleAdmin}}
	auditor := broker.Principal{Subject: "auditor", StaffRoles: []string{broker.RoleAuditor}}
	key := make([]byte, 20)
	now := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	code := approval.TOTPCode(key, now.Unix()/30)
	handler := ingress.HTTP{
		Admin: adminAPI{gw}, Roles: roleManager,
		AdminAuth: ingress.Tokens{"admin": admin, "auditor": auditor,
			"mixed": {Subject: "mixed", Roles: []string{broker.RoleAdmin}}},
		Audit: gw.Audit, TOTP: &approval.TOTP{
			Lookup: func(context.Context, string) ([]byte, error) { return key, nil },
			Now:    func() time.Time { return now },
		},
	}.Handler()
	call := func(token, method, path, body string, status int) []byte {
		t.Helper()
		request := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("X-Airlock-TOTP", code)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != status {
			t.Fatalf("%s %s: %d, want %d: %s", method, path, response.Code, status, response.Body)
		}
		return response.Body.Bytes()
	}

	const roleBody = `{"name":"ops-reader","enabled":true,"permissions":[{"kind":"tool","upstreams":["ops"],"access":["read"],"match":["pods_*"],"exclude":["ops.pods_log"]}]}`
	call("mixed", http.MethodGet, "/admin/roles", "", http.StatusUnauthorized)
	call("auditor", http.MethodPost, "/admin/roles", roleBody, http.StatusUnauthorized)
	validCode := code
	code = ""
	call("admin", http.MethodPost, "/admin/roles", roleBody, http.StatusForbidden)
	code = validCode
	call("admin", http.MethodPost, "/admin/roles", roleBody, http.StatusCreated)
	call("admin", http.MethodPut, "/admin/roles/yaml-role", `{"version":1}`, http.StatusConflict)
	opts, err := gw.userOptions(ctx)
	if err != nil || !slices.Contains(opts.Roles, "ops-reader") || slices.Contains(opts.Roles, broker.RoleAdmin) {
		t.Fatalf("new role must be available before capability approval: %+v %v", opts, err)
	}

	upstream := controlplane.Upstream{
		Transport: broker.TransportStdio,
		Container: &controlplane.Container{Image: "mock/ops:v1", Args: []string{"-test.run=^TestMCPChild$"}},
	}
	rule := controlplane.Rule{Name: "pods", Upstream: "ops", Match: []string{"pods_get"}, Access: "read"}
	_, err = gw.CreateDynamicUpstream(ctx, "ops", true, upstream, []controlplane.Rule{rule}, nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	waitPending(t, gw, 1)
	pending, err := gw.ListExports(ctx, "pending")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.ToolReviews.Approve(ctx, pending[0].ID, "reviewer"); err != nil {
		t.Fatal(err)
	}
	gw.requestSync("test role publication")
	if err := gw.WaitSync(ctx); err != nil {
		t.Fatal(err)
	}

	var preview broker.RolePreview
	raw := call("auditor", http.MethodPost, "/admin/roles/preview",
		`{"permissions":[{"kind":"tool","upstreams":["ops"],"match":["ops.pods_get"]}]}`, http.StatusOK)
	if err := json.Unmarshal(raw, &preview); err != nil || preview.Counts["tools"] != 1 {
		t.Fatalf("preview %s: %v", raw, err)
	}
	var view broker.RoleView
	raw = call("auditor", http.MethodGet, "/admin/roles/ops-reader", "", http.StatusOK)
	if err := json.Unmarshal(raw, &view); err != nil || view.Counts["tools"] != 1 || view.Version != 1 {
		t.Fatalf("detail %s: %v", raw, err)
	}

	for _, kind := range []broker.AccountKind{broker.AccountKindUser, broker.AccountKindService} {
		principal := broker.Principal{Subject: "caller", AccountKind: kind}
		if visible := gw.rt().catalog.VisibleFor(principal, broker.KindTool); len(visible) != 0 {
			t.Fatalf("%s sees grants without roles: %v", kind, visible)
		}
		principal.Roles = []string{"ops-reader"}
		registry, err := gw.RegistryFor(ctx, principal)
		if err != nil || len(registry.Tools) != 1 || !registry.Tools[0].Available || registry.Tools[0].Name != "ops.pods_get" {
			t.Fatalf("%s registry: %+v (%v)", kind, registry, err)
		}
	}
	live, err := gw.GetDynamicUpstream(ctx, "ops")
	if err != nil {
		t.Fatal(err)
	}
	rule.Prefix = "support."
	if _, err := gw.UpdateDynamicUpstream(ctx, "ops", live.Version, true, upstream, []controlplane.Rule{rule}, broker.SecretKeep, nil, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := gw.WaitSync(ctx); err != nil {
		t.Fatal(err)
	}
	visibleAfterRename := gw.rt().catalog.VisibleFor(broker.Principal{Roles: []string{"ops-reader"}}, broker.KindTool)
	if len(visibleAfterRename) != 1 || visibleAfterRename[0].Meta.Name != "support.pods_get" {
		t.Fatalf("raw name grant should follow the renamed exposure: %v", visibleAfterRename)
	}

	if _, err := gw.Accounts.CreateService(ctx, "bot", accounts.Profile{Roles: []string{"ops-reader"}}, false); err != nil {
		t.Fatal(err)
	}
	raw = call("admin", http.MethodDelete, "/admin/roles/ops-reader", "", http.StatusConflict)
	if !strings.Contains(string(raw), `"accounts":["bot"]`) {
		t.Fatalf("missing reference: %s", raw)
	}

	call("admin", http.MethodPut, "/admin/roles/ops-reader", `{"version":1,"enabled":false}`, http.StatusOK)
	call("admin", http.MethodPut, "/admin/roles/ops-reader", `{"version":1,"enabled":true}`, http.StatusConflict)
	if err := gw.WaitSync(ctx); err != nil {
		t.Fatal(err)
	}
	if visible := gw.rt().catalog.VisibleFor(broker.Principal{Roles: []string{"ops-reader"}}, broker.KindTool); len(visible) != 0 {
		t.Fatalf("disabled role still grants: %v", visible)
	}

	call("admin", http.MethodDelete, "/admin/roles/ops-reader?force=true", "", http.StatusNoContent)
	if _, err := gw.store.Roles.Get(ctx, "ops-reader"); !errors.Is(err, broker.ErrRoleNotFound) {
		t.Fatalf("deleted role: %v", err)
	}
	for _, outcome := range []string{"role.create", "role.update", "role.delete"} {
		events, err := gw.AuditLog.Search(ctx, broker.AuditQuery{Subject: "admin", Tool: "role/ops-reader", Outcome: outcome})
		if err != nil || len(events) != 1 {
			t.Fatalf("audit %s: %v (%v)", outcome, events, err)
		}
	}
}

func TestRoleMatchingUsesBackendAndBothNames(t *testing.T) {
	target := roleTarget{kind: "tool", upstreams: []string{"ops", "ops-backup"}, name: "ops.pods_get", raw: "pods_get", access: broker.AccessRead}
	permission := broker.RolePermission{Kind: "tool", Upstreams: []string{"ops"}, Match: []string{"pods_*"}}
	if target.matches([]broker.RolePermission{permission}) {
		t.Fatal("permission skipped a selectable backend")
	}
	permission.Upstreams = []string{"ops*"}
	if !target.matches([]broker.RolePermission{permission}) {
		t.Fatal("raw name should match")
	}
	permission.Exclude = []string{"ops.pods_get"}
	if target.matches([]broker.RolePermission{permission}) {
		t.Fatal("exposed name exclusion must override raw name match")
	}
	permission.Exclude = nil
	permission.Match = []string{"ops.pods_*"}
	if !target.matches([]broker.RolePermission{permission}) {
		t.Fatal("exposed name should match")
	}
}
