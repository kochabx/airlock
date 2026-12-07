package app

import (
	"path/filepath"
	"testing"

	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/exports"
)

// The shipped example configurations must compile into a catalog. Rule
// tools appear only once reviewed; kubernetes declares k8s.pods_log
// explicitly, so it starts with that one.
func TestExampleCatalogs(t *testing.T) {
	for name, tools := range map[string]int{"local-stdio": 3, "kubernetes": 1} {
		cfg, err := controlplane.Load(filepath.Join("..", "..", "examples", name, "airlock.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if name == "kubernetes" && len(cfg.Rules) == 0 {
			t.Fatal("kubernetes: rules not loaded")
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
