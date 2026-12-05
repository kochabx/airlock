package controlplane

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestChartReplicaStorageGuard renders the chart to check that more than one
// replica is refused unless storage.mode is really postgres (not merely
// mentioned in a comment).
func TestChartReplicaStorageGuard(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not installed")
	}
	cases := []struct {
		name, values string
		ok           bool
	}{
		{"single replica local", "replicaCount: 1\nconfig:\n  airlock.yaml: |\n    storage:\n      mode: local\n", true},
		{"multi replica postgres", "replicaCount: 3\n", true},
		{"autoscaling local", "replicaCount: 1\nautoscaling:\n  enabled: true\nconfig:\n  airlock.yaml: |\n    storage:\n      mode: local\n", false},
		{"postgres only in comment", "replicaCount: 2\nconfig:\n  airlock.yaml: |\n    # mode: postgres once the database is ready\n    storage:\n      mode: local\n", false},
		{"invalid config", "replicaCount: 1\nconfig:\n  airlock.yaml: |\n    storage: [\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			values := filepath.Join(t.TempDir(), "values.yaml")
			if err := os.WriteFile(values, []byte(tc.values), 0600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.CommandContext(t.Context(), helm, "template", "t", filepath.Join("..", "..", "charts"), "-f", values).CombinedOutput()
			if tc.ok && err != nil {
				t.Fatalf("render failed: %v\n%s", err, out)
			}
			if !tc.ok && (err == nil || !strings.Contains(string(out), "config.airlock.yaml")) {
				t.Fatalf("render accepted, or failed for another reason: %v\n%s", err, out)
			}
		})
	}
}
