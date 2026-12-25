package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kochabx/airlock/internal/dataplane/binding"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/storage/memstore"
)

func TestExampleCatalogs(t *testing.T) {
	ctx := t.Context()
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "kubernetes", "seed.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := controlplane.Load(filepath.Join("testdata", "stdio", "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	store := memstore.NewCapabilityStore()
	if _, err := manage.SeedImport(ctx, store, nil, raw, "test", cfg); err != nil {
		t.Fatal(err)
	}
	tools, err := store.ListTools(ctx, "", "")
	if err != nil || len(tools) == 0 {
		t.Fatalf("expected seeded tools, got %d err=%v", len(tools), err)
	}
	applied, _, err := ApplyPlugins(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := compileCatalog(ctx, store, applied)
	if err != nil {
		t.Fatalf("compileCapabilities: %v", err)
	}
	// Seeded tools are discovered until approved, so compiled catalog starts empty.
	if got := len(cat.Bindings(binding.KindTool)); got != 0 {
		t.Fatalf("expected 0 active tools before approval, got %d", got)
	}
}
