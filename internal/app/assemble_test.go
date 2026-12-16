package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/exports"
)

// The stdio fixture and Kubernetes example must compile into a catalog. Rule
// tools appear only once reviewed; kubernetes declares k8s.pods_log
// explicitly, so it starts with that one.
func TestExampleCatalogs(t *testing.T) {
	k8sDir := t.TempDir()
	k8sBase, err := os.ReadFile(filepath.Join("..", "..", "examples", "kubernetes", "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	k8sSeed, err := os.ReadFile(filepath.Join("..", "..", "examples", "kubernetes", "seed.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	k8sConfig := filepath.Join(k8sDir, "airlock.yaml")
	if err := os.WriteFile(k8sConfig, append(append(k8sBase, '\n'), k8sSeed...), 0o600); err != nil {
		t.Fatal(err)
	}

	for config, tools := range map[string]int{
		filepath.Join("testdata", "stdio", "airlock.yaml"): 3,
		k8sConfig: 1,
	} {
		cfg, err := controlplane.Load(config)
		if err != nil {
			t.Fatal(err)
		}
		if tools == 1 && len(cfg.Rules) == 0 {
			t.Fatal("kubernetes: rules not loaded")
		}
		applied, _, err := ApplyPlugins(cfg)
		if err != nil {
			t.Fatal(err)
		}
		catalog, err := compileCatalog(applied)
		if err != nil {
			t.Fatalf("%s: %v", config, err)
		}
		if got := len(catalog.Bindings(exports.KindTool)); got != tools {
			t.Errorf("%s: %d tools, want %d", config, got, tools)
		}
	}
}
