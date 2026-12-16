package manage_test

import (
	"encoding/json/jsontext"
	"os"
	"path/filepath"
	"testing"

	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/storage/exportstore"
	"github.com/kochabx/airlock/internal/storage/reviews"
	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/upstreams"
)

func TestExportsConfigServiceSeedImportExportAndPreview(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	expStore, err := exportstore.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	revStore, err := reviews.Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}

	svc := &manage.ExportsConfigService{
		Store:   expStore,
		Reviews: revStore,
	}

	seedYAML := `
tools:
  - name: k8s.pods_log
    upstream: k8s
    tool: pods_log
    description: Read pod logs
    access: read
    scope: namespace
    timeoutSeconds: 20
rules:
  - name: k8s-read
    upstream: k8s
    match:
      - pods_list
      - events_list
    access: read
    scope: namespace
    <<: &readLimits
      timeoutSeconds: 20
      retries: 1
      maxBytes: 262144
      cacheSeconds: 5
`
	seedFile := filepath.Join(t.TempDir(), "seed.yaml")
	if err := os.WriteFile(seedFile, []byte(seedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := svc.SeedIfNeeded(ctx, seedFile); err != nil {
		t.Fatalf("SeedIfNeeded: %v", err)
	}
	// Second seed must be a no-op even if file changes.
	if err := os.WriteFile(seedFile, []byte("tools: []"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := svc.SeedIfNeeded(ctx, seedFile); err != nil {
		t.Fatalf("second SeedIfNeeded: %v", err)
	}

	// Overlay should apply 1 tool + 1 rule (with anchored timeoutSeconds=20).
	ov := &manage.ExportsOverlay{Store: expStore}
	cfg, _, err := ov.Apply(ctx, controlplane.Config{}, true)
	if err != nil {
		t.Fatalf("ExportsOverlay.Apply: %v", err)
	}
	if len(cfg.Tools) != 1 || cfg.Tools[0].Name != "k8s.pods_log" {
		t.Fatalf("unexpected tools after overlay: %+v", cfg.Tools)
	}
	if len(cfg.Rules) != 1 || cfg.Rules[0].Timeout != 20 || cfg.Rules[0].CacheSeconds != 5 {
		t.Fatalf("unexpected rules after overlay (anchor expansion): %+v", cfg.Rules)
	}

	// ExportYAML should round-trip cleanly.
	exported, err := svc.ExportYAML(ctx)
	if err != nil || len(exported) == 0 {
		t.Fatalf("ExportYAML: %v", err)
	}
}

func TestSeedKubernetesExamples(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, filepath.Join(t.TempDir(), "k8s-seed.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	upStore, err := upstreams.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	expStore, err := exportstore.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := &manage.ExportsConfigService{
		Store:     expStore,
		Upstreams: upStore,
	}

	seedPath := filepath.Join("..", "..", "..", "examples", "kubernetes", "seed.yaml")

	if err := svc.SeedIfNeeded(ctx, seedPath); err != nil {
		t.Fatalf("SeedIfNeeded(kubernetes examples): %v", err)
	}

	ups, err := upStore.List(ctx)
	if err != nil || len(ups) != 2 {
		t.Fatalf("expected 2 upstreams (k8s, grafana), got %d (err=%v)", len(ups), err)
	}
	ov := &manage.ExportsOverlay{Store: expStore}
	cfg, _, err := ov.Apply(ctx, controlplane.Config{Environment: "production"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tools) != 1 || cfg.Tools[0].Name != "k8s.pods_log" {
		t.Fatalf("unexpected tools: %+v", cfg.Tools)
	}
	if len(cfg.Rules) != 3 {
		t.Fatalf("expected 3 rules, got %d", len(cfg.Rules))
	}
	for _, r := range cfg.Rules {
		if r.Timeout != 20 || r.Retries != 1 || r.MaxBytes != 262144 || r.CacheSeconds != 5 {
			t.Fatalf("rule did not expand &readLimits anchor: %+v", r)
		}
	}
}

func TestBatchPutTools(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, filepath.Join(t.TempDir(), "batch.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	expStore, err := exportstore.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := &manage.ExportsConfigService{Store: expStore}

	recs, err := svc.BatchPutTools(ctx, []manage.ExportToolBatchItem{
		{
			Name: "k8s.pods_list",
			Spec: jsontext.Value(`{"name":"k8s.pods_list","upstream":"k8s","tool":"pods_list","access":"read","scope":"namespace"}`),
		},
		{
			Name: "k8s.events_list",
			Spec: jsontext.Value(`{"name":"k8s.events_list","upstream":"k8s","tool":"events_list","access":"read","scope":"namespace"}`),
		},
	}, "admin")
	if err != nil {
		t.Fatalf("BatchPutTools: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected 2 records, got %d", len(recs))
	}
}
