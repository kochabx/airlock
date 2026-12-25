package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/dataplane/binding"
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
	if cfg.Upstreams == nil {
		cfg.Upstreams = map[string]controlplane.Upstream{}
	}
	cfg.Upstreams["strata"] = controlplane.Upstream{
		Transport: "http",
		Endpoint:  "https://mcp.internal.example/strata/mcp",
	}
	store := memstore.NewCatalogStore()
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

func TestSeedTOFUAndStrataWildcard(t *testing.T) {
	ctx := t.Context()
	strataTools, err := os.ReadFile(filepath.Join("..", "..", "deploy", "mcp", "strata", "seed", "tools.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	strataUpstreams, err := os.ReadFile(filepath.Join("..", "..", "deploy", "mcp", "strata", "seed", "upstreams.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	seedYAML := "upstreams:\n" + string(strataUpstreams) + "\ntools:\n" + string(strataTools)

	cfg, err := controlplane.Load(filepath.Join("testdata", "stdio", "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Upstreams == nil {
		cfg.Upstreams = map[string]controlplane.Upstream{}
	}
	cfg.Upstreams["strata"] = controlplane.Upstream{
		Transport: "http",
		Endpoint:  "https://mcp.internal.example/strata/mcp",
	}
	store := memstore.NewCatalogStore()
	if _, err := manage.SeedImport(ctx, store, nil, []byte(seedYAML), "bootstrap", cfg); err != nil {
		t.Fatal(err)
	}
	tools, err := store.ListTools(ctx, "strata", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range tools {
		if rec.Downstream == "*" {
			t.Fatalf("wildcard entry should not create a '*' tool row")
		}
	}

	seq, err := store.BeginScan(ctx, "strata")
	if err != nil {
		t.Fatal(err)
	}
	descs := []broker.Descriptor{
		{Name: "search_content", Description: "search", InputSchema: map[string]any{"type": "object"}},
		{Name: "read_file", Description: "read", InputSchema: map[string]any{"type": "object"}},
		{Name: "list_files", Description: "list", InputSchema: map[string]any{"type": "object"}},
		{Name: "archive_info", Description: "info", InputSchema: map[string]any{"type": "object"}},
	}
	if _, drifted, approved, err := store.CommitScan(ctx, "strata", seq, descs, manage.DescriptorSignals, false); err != nil {
		t.Fatal(err)
	} else if drifted != 0 || approved != 4 {
		t.Fatalf("expected 4 auto-approved strata tools, got approved=%d drifted=%d", approved, drifted)
	}

	applied, _, err := ApplyPlugins(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := compileCatalog(ctx, store, applied)
	if err != nil {
		t.Fatal(err)
	}
	bindings := cat.Bindings(binding.KindTool)
	if len(bindings) != 4 {
		t.Fatalf("expected 4 compiled strata bindings, got %d", len(bindings))
	}
	b, ok := cat.Lookup(binding.KindTool, "strata.search_content")
	if !ok || len(b.Meta.Aliases) == 0 {
		t.Fatalf("expected strata.search_content to keep explicit aliases, got ok=%v aliases=%v", ok, b.Meta.Aliases)
	}
	if _, ok := cat.Lookup(binding.KindTool, "strata.list_files"); !ok {
		t.Fatal("expected wildcard-exposed strata.list_files to be active")
	}
}
