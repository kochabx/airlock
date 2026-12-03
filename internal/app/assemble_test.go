package app

import (
	"path/filepath"
	"testing"

	"airlock/internal/controlplane"
	"airlock/internal/exports"
)

// The shipped example configurations must compile into a catalog.
func TestExampleCatalogs(t *testing.T) {
	for name, tools := range map[string]int{"airlock.example.yaml": 3, "airlock.http.example.yaml": 2, "airlock.production.example.yaml": 5, "airlock.k8s-mcp.example.yaml": 18} {
		cfg, err := controlplane.Load(filepath.Join("..", "..", "config", name))
		if err != nil {
			t.Fatal(err)
		}
		applied, _, err := ApplyPlugins(cfg)
		if err != nil {
			t.Fatal(err)
		}
		catalog, err := compileCatalog(applied)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := len(catalog.Bindings(exports.KindTool)); got != tools {
			t.Errorf("%s: %d tools, want %d", name, got, tools)
		}
	}
}
