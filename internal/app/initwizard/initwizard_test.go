package initwizard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/app/preflight"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func startDevMCP(t *testing.T) string {
	t.Helper()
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
	return ts.URL
}

func TestInitProfilesLoad(t *testing.T) {
	t.Setenv("AIRLOCK_CONSOLE_SESSION_KEY", strings.Repeat("a", 64))
	t.Setenv("AIRLOCK_PLANS_KEY", strings.Repeat("b", 64))
	t.Setenv("AIRLOCK_PLANS_DSN", "postgres://airlock@localhost/airlock")
	t.Setenv("AIRLOCK_REDIS_PASSWORD", "secret")
	for _, profile := range []string{ProfileStandalone, ProfileHA} {
		t.Run(profile, func(t *testing.T) {
			dir := t.TempDir()
			opts := InitOptions{Dir: dir, Profile: profile, Upstreams: map[string]string{"k8s": startDevMCP(t)}}
			if profile == ProfileHA {
				opts.Upstreams = map[string]string{"k8s": "https://k8s-mcp.internal.example/mcp"}
				opts.Offline = true
			}
			res, err := Init(t.Context(), opts)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := controlplane.Load(filepath.Join(dir, "airlock.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.SecretKey.IsZero() || len(cfg.Upstreams) != 1 || len(cfg.Roles) != 0 {
				t.Fatalf("config: %+v", cfg)
			}
			switch profile {
			case ProfileStandalone:
				if !cfg.Storage.IsSQLite() || !slices.Equal(res.ReadOnly["k8s"], []string{"pods_list"}) {
					t.Fatalf("standalone: %+v %v", cfg.Storage, res.ReadOnly["k8s"])
				}
			case ProfileHA:
				if !cfg.Storage.IsPostgres() || cfg.TLS == nil || cfg.AdminListen == "" {
					t.Fatalf("ha: %+v", cfg)
				}
				if info, err := os.Stat(filepath.Join(dir, "certs", "client.key")); err != nil || info.Mode().Perm() != 0o600 {
					t.Fatalf("client key: %v %v", info, err)
				}
				if report := preflight.Check(t.Context(), filepath.Join(dir, "airlock.yaml")); slices.ContainsFunc(report.Checks, func(f preflight.Finding) bool {
					return f.Status == "fail" && strings.Contains(f.Name, "tls")
				}) {
					t.Fatalf("generated certificates fail check: %+v", report.Checks)
				}
			}
			if _, err := Init(t.Context(), opts); err == nil {
				t.Fatal("init overwrote existing files without --force")
			}
			opts.Force = true
			if _, err := Init(t.Context(), opts); err != nil {
				t.Fatal(err)
			}
			if len(res.Files) < 3 {
				t.Fatalf("files: %v", res.Files)
			}
		})
	}
}
