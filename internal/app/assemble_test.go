package app

import (
	"path/filepath"
	"testing"

	"airlock/internal/controlplane"
	"airlock/internal/exports"
)

// The shipped example configurations must compile into a catalog.
func TestExampleCatalogs(t *testing.T) {
	for name, tools := range map[string]int{"local-stdio": 3, "http-grafana": 2, "production": 5, "k8s-mcp": 18} {
		cfg, err := controlplane.Load(filepath.Join("..", "..", "examples", name, "airlock.yaml"))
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
