package app

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/ingress/admin"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestDynamicUpstreamsEndToEnd(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AIRLOCK_TEST_CHILD_MARKER", filepath.Join(dir, "closed"))
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	t.Setenv("AIRLOCK_UPSTREAMS_SECRET_KEY", strings.Repeat("ab", 32))

	// Static HTTP MCP server to test YAML-cannot-be-overwritten.
	staticSrv := mcp.NewServer(&mcp.Implementation{Name: "static", Version: "1.0"}, nil)
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return staticSrv }, nil)
	httpSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/authenticated" && r.Header.Get("Authorization") != "Bearer upstream-test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mcpHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(httpSrv.Close)
	caFile := filepath.Join(dir, "upstream-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: httpSrv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := controlplane.Config{
		Environment: "development",
		SecretKey:   controlplane.SecretFromEnv("AIRLOCK_UPSTREAMS_SECRET_KEY"),
		Storage:     controlplane.Storage{Path: filepath.Join(dir, "airlock.db")},
		TLS:         &controlplane.TLS{CAFile: caFile},
		Upstreams: map[string]controlplane.Upstream{
			"static-http": {Transport: broker.TransportHTTP, Endpoint: httpSrv.URL},
		},
	}

	gw, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gw.Close() }()

	caps := gw.upstreamsSvc.Capabilities(t.Context())
	if !caps.Enabled || !caps.ContainerEnabled || !caps.EncryptionEnabled || !caps.IsolatedNetwork {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	// Cannot overwrite static YAML upstream.
	_, err = gw.upstreamsSvc.Create(t.Context(), "static-http", true, controlplane.Upstream{
		Transport: broker.TransportHTTP, Endpoint: httpSrv.URL,
	}, nil, nil, "admin")
	if err != brokercp.ErrUpstreamStaticConflict {
		t.Fatalf("expected ErrUpstreamStaticConflict, got %v", err)
	}

	// Create dynamic containerized stdio upstream with encrypted KV secret.
	u := controlplane.Upstream{
		Transport: broker.TransportStdio,
		Container: &controlplane.Container{
			Image:     "mock/dyn-ops:v1",
			Args:      []string{"-test.run=^TestMCPChild$"},
			SecretEnv: map[string]string{"API_TOKEN": "store:dyn-ops#token"},
		},
	}
	rules := []controlplane.Rule{
		{Name: "dyn-ops-read", Upstream: "dyn-ops", Match: []string{"*"}, Access: "read"},
	}
	created, err := gw.upstreamsSvc.Create(t.Context(), "dyn-ops", true, u, rules, map[string]string{"token": "s3cret-val"}, "admin")
	if err != nil {
		t.Fatalf("CreateDynamicUpstream: %v", err)
	}
	if !created.HasSecret || len(created.SecretKeys) != 1 || created.SecretKeys[0] != "token" {
		t.Fatalf("unexpected secret metadata: %+v", created)
	}

	// Secret resolves via Secrets.Lease without leaking in List/Get.
	lease, err := gw.Secrets.Lease(t.Context(), gw.Principal, "store:dyn-ops#token")
	if err != nil || lease.Values["value"] != "s3cret-val" {
		t.Fatalf("Secrets.Lease(store:dyn-ops#token): %v %+v", err, lease.Values)
	}
	_ = lease.Release(t.Context())

	list, err := gw.upstreamsSvc.List(t.Context())
	if err != nil || len(list) != 1 || list[0].Name != "dyn-ops" {
		t.Fatalf("ListDynamicUpstreams: %v %+v", err, list)
	}
	rawJSON, _ := json.Marshal(list)
	if bytes.Contains(rawJSON, []byte("s3cret-val")) {
		t.Fatal("plaintext secret leaked in ListDynamicUpstreams")
	}

	if err := gw.WaitSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Probe live dynamic upstream.
	probe, err := gw.ProbeUpstream(t.Context(), "dyn-ops")
	if err != nil || !probe.Healthy || len(probe.Tools) == 0 {
		t.Fatalf("ProbeUpstream: %v %+v", err, probe)
	}

	// Upgrade image & verify digest changed and history recorded.
	upgraded, err := gw.upstreamsSvc.Upgrade(t.Context(), "dyn-ops", "mock/dyn-ops:v2", "admin")
	if err != nil {
		t.Fatalf("UpgradeUpstream: %v", err)
	}
	if upgraded.Version <= created.Version || upgraded.ImageDigest != "" {
		t.Fatalf("unexpected upgrade result: %+v", upgraded)
	}

	if err := gw.WaitSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	applied, err := gw.store.Upstreams.Get(t.Context(), "dyn-ops")
	if err != nil || applied.ImageDigest == "" {
		t.Fatalf("resolved image: %+v %v", applied, err)
	}

	hist, err := gw.upstreamsSvc.ListHistory(t.Context(), "dyn-ops")
	if err != nil || len(hist) < 2 {
		t.Fatalf("ListUpstreamHistory: %v %+v", err, hist)
	}

	// Rollback to version 1.
	rolled, err := gw.upstreamsSvc.Rollback(t.Context(), "dyn-ops", 1, "admin")
	if err != nil || rolled.Version <= upgraded.Version {
		t.Fatalf("RollbackUpstream: %v %+v", err, rolled)
	}

	// Delete dynamic upstream and confirm it is gone from runtime.
	if err := gw.upstreamsSvc.Delete(t.Context(), "dyn-ops", "admin"); err != nil {
		t.Fatalf("DeleteDynamicUpstream: %v", err)
	}
	if err := gw.WaitSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := gw.rt().downstreams["dyn-ops"]; ok {
		t.Fatal("deleted upstream still present in runtime")
	}

	// Verify HTTP adapter works end-to-end.
	now := time.Unix(1764633600, 0)
	key := []byte("12345678901234567890")
	enrolled := false
	h := httpserver.Server{
		Admin: httpserver.AdminPlaneConfig{Mount: func(e *gin.Engine, rt *httpserver.Runtime) {
			admin.Mount(e, rt, admin.Config{
				AdminAuth: staticAdminAuth{},
				Admin:     adminAPI{gw},
				Upstreams: upstreamAPI{gw: gw, svc: gw.upstreamsSvc},
				TOTP: &approval.TOTP{
					Lookup: func(context.Context, string) ([]byte, error) {
						if !enrolled {
							return nil, nil
						}
						return key, nil
					},
					Replay: &approval.MemoryReplay{},
					Now:    func() time.Time { return now },
				},
			})
		}},
		Shared: httpserver.SharedInfraConfig{Logger: slog.New(slog.DiscardHandler), Audit: &audit.JSONL{Writer: io.Discard}},
	}
	srv := httptest.NewServer(h.Handler())
	t.Cleanup(srv.Close)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/admin/upstreams/capabilities", nil)
	req.Header.Set("Authorization", "Bearer admin-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /admin/upstreams/capabilities: %v %v", err, resp)
	}
	_ = resp.Body.Close()

	payload, err := json.Marshal(map[string]any{
		"name": "dyn-http", "enabled": true,
		"upstream": map[string]any{
			"transport": "http", "endpoint": httpSrv.URL + "/authenticated",
			"allowPrivateNetwork": true, "secretRef": "store:dyn-http#token",
		},
		"secrets": map[string]string{"token": "upstream-test-token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	code := approval.TOTPCode(key, now.Unix()/30)
	install := func(wantStatus int, want string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/admin/upstreams", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer admin-token")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Airlock-TOTP", code)
		w := httptest.NewRecorder()
		srv.Config.Handler.ServeHTTP(w, req)
		if w.Code != wantStatus || !strings.Contains(w.Body.String(), want) ||
			strings.Contains(w.Body.String(), "upstream-test-token") {
			t.Fatalf("install: status %d, body %s", w.Code, w.Body.String())
		}
	}
	install(http.StatusForbidden, "totp_not_enrolled")
	enrolled = true
	install(http.StatusCreated, `"secretKeys":["token"]`)
	install(http.StatusForbidden, "totp_replayed")
	if err := gw.WaitSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if probe, err := gw.ProbeUpstream(t.Context(), "dyn-http"); err != nil || !probe.Healthy {
		t.Fatalf("probe authenticated HTTP upstream: %+v, %v", probe, err)
	}
}

type staticAdminAuth struct{}

func (staticAdminAuth) Authenticate(_ context.Context, token string, _ map[string]string) (broker.Principal, error) {
	if token == "admin-token" {
		return broker.Principal{Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}, nil
	}
	return broker.Principal{}, errors.New("unauthenticated")
}

func TestDynamicUpstreamSurvivesRestartNotShadowed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GORACE", "atexit_sleep_ms=0")

	dynSrv := mcp.NewServer(&mcp.Implementation{Name: "dyn", Version: "1.0"}, nil)
	httpSrv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return dynSrv }, nil))
	t.Cleanup(httpSrv.Close)

	cfg := controlplane.Config{
		Environment: "development",
		Storage:     controlplane.Storage{Path: filepath.Join(dir, "airlock.db")},
	}
	gw1, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	u := controlplane.Upstream{Transport: broker.TransportHTTP, Endpoint: httpSrv.URL, AllowPrivateNetwork: true}
	created, err := gw1.upstreamsSvc.Create(t.Context(), "dyn-restart", true, u, nil, nil, "admin")
	if err != nil {
		_ = gw1.Close()
		t.Fatal(err)
	}
	_ = gw1.Close()

	// Restart a fresh gateway against the same SQLite store.
	gw2, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gw2.Close() }()

	list, err := gw2.upstreamsSvc.List(t.Context())
	if err != nil || len(list) != 1 {
		t.Fatalf("ListDynamicUpstreams after restart: %v %+v", err, list)
	}
	if list[0].Shadowed {
		t.Fatalf("dynamic upstream falsely marked shadowed after restart: %+v", list[0])
	}
	updated, err := gw2.upstreamsSvc.Update(t.Context(), "dyn-restart", created.Version, true, u, nil, brokercp.SecretKeep, nil, nil, "admin")
	if err != nil {
		t.Fatalf("UpdateDynamicUpstream after restart failed: %v", err)
	}
	if updated.Version != created.Version+1 {
		t.Fatalf("unexpected version: got %d, want %d", updated.Version, created.Version+1)
	}
}

func TestDynamicUpstreamActiveWithoutRules(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GORACE", "atexit_sleep_ms=0")

	dynSrv := mcp.NewServer(&mcp.Implementation{Name: "dyn", Version: "1.0"}, nil)
	type pingArgs struct{}
	mcp.AddTool(dynSrv, &mcp.Tool{Name: "ping", Description: "Ping tool"}, func(context.Context, *mcp.CallToolRequest, pingArgs) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "pong"}}}, nil, nil
	})
	httpSrv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return dynSrv }, nil))
	t.Cleanup(httpSrv.Close)

	cfg := controlplane.Config{
		Environment: "development",
		Storage:     controlplane.Storage{Path: filepath.Join(dir, "airlock.db")},
	}
	gw, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gw.Close() }()

	u := controlplane.Upstream{Transport: broker.TransportHTTP, Endpoint: httpSrv.URL, AllowPrivateNetwork: true}
	created, err := gw.upstreamsSvc.Create(t.Context(), "dyn-no-rules", true, u, nil, nil, "admin")
	if err != nil {
		t.Fatalf("Create dynamic upstream: %v", err)
	}
	if err := gw.WaitSync(t.Context()); err != nil {
		t.Fatal(err)
	}

	rt := gw.rt()
	if _, ok := rt.upstreams["dyn-no-rules"]; !ok {
		t.Fatalf("upstream dyn-no-rules missing from rt.upstreams")
	}
	if _, ok := rt.downstreams["dyn-no-rules"]; !ok {
		t.Fatalf("upstream dyn-no-rules missing from rt.downstreams")
	}

	snap := adminAPI{gw}.Snapshot(t.Context())
	upstreams, _ := snap["upstreams"].([]map[string]any)
	foundSnap := false
	for _, item := range upstreams {
		if item["name"] == "dyn-no-rules" {
			foundSnap = true
			break
		}
	}
	if !foundSnap {
		t.Fatalf("upstream dyn-no-rules missing from admin snapshot: %+v", upstreams)
	}

	adminPrincipal := broker.Principal{Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}
	reg, err := gw.RegistryFor(t.Context(), adminPrincipal)
	if err != nil {
		t.Fatalf("RegistryFor: %v", err)
	}
	foundTool := false
	for _, tool := range reg.Tools {
		if tool.Upstream == "dyn-no-rules" && tool.Name == "dyn-no-rules.ping" {
			if tool.Status != "unexported" {
				t.Fatalf("expected unexported status for dyn-no-rules.ping, got %q", tool.Status)
			}
			foundTool = true
			break
		}
	}
	if !foundTool {
		t.Fatalf("expected dyn-no-rules.ping in registry tools, got %+v", reg.Tools)
	}

	// Disabling removes it from active runtime upstreams/downstreams.
	if _, err := gw.upstreamsSvc.Update(t.Context(), "dyn-no-rules", created.Version, false, u, nil, brokercp.SecretKeep, nil, nil, "admin"); err != nil {
		t.Fatalf("disable dynamic upstream: %v", err)
	}
	if err := gw.WaitSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	rt = gw.rt()
	if _, ok := rt.upstreams["dyn-no-rules"]; ok {
		t.Fatalf("disabled upstream still present in rt.upstreams")
	}
	if _, ok := rt.downstreams["dyn-no-rules"]; ok {
		t.Fatalf("disabled upstream still present in rt.downstreams")
	}
}
