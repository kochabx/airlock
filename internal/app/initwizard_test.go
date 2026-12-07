package app

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/controlplane"
)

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
			if !cfg.Approval.RequireEncryption || cfg.Console.SessionKey.IsZero() || len(cfg.Rules) != 1 || cfg.Rules[0].Access != "read" {
				t.Fatalf("config: %+v", cfg)
			}
			switch profile {
			case ProfileStandalone:
				if cfg.Storage.Mode != controlplane.StorageSQLite || !slices.Equal(cfg.Rules[0].Match, []string{"pods_list"}) {
					t.Fatalf("standalone: %+v %v", cfg.Storage, cfg.Rules[0].Match)
				}
			case ProfileHA:
				if cfg.Storage.Mode != controlplane.StoragePostgres || cfg.TLS == nil || cfg.AdminListen == "" ||
					cfg.Rules[0].Match[0] != initPlaceholder {
					t.Fatalf("ha: %+v", cfg)
				}
				if info, err := os.Stat(filepath.Join(dir, "certs", "client.key")); err != nil || info.Mode().Perm() != 0o600 {
					t.Fatalf("client key: %v %v", info, err)
				}
				if report := Check(t.Context(), filepath.Join(dir, "airlock.yaml")); slices.ContainsFunc(report.Checks, func(f Finding) bool {
					return f.Status == checkFail && strings.Contains(f.Name, "tls")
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
			if len(res.Files) < 4 {
				t.Fatalf("files: %v", res.Files)
			}
		})
	}
}
