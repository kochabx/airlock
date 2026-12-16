package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
)

// TestStdioStderrScrubbedByEgress: the composition root injects egress DLP
// into the connector, so a crashing child's credentials never surface.
func TestStdioStderrScrubbedByEgress(t *testing.T) {
	script := filepath.Join(t.TempDir(), "crash.sh")
	body := "#!/bin/sh\necho 'starting with password=hunter2-very-secret' >&2\necho 'Error: Cannot find module @acme/mcp' >&2\nexit 1\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	rc, err := defaultRunnerClient(controlplane.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	if err := rc.Reconcile(t.Context(), 1, []brokercp.RunnerWorkload{{
		Name: "crash", Image: script, SpecHash: "crash-1",
	}}); err != nil {
		t.Fatal(err)
	}
	err = connectOnly(t.Context(), controlplane.Config{}, "crash", controlplane.Upstream{Transport: "stdio", Container: &controlplane.Container{Image: script}}, rc)
	if err == nil {
		t.Fatal("crashing child connected")
	}
	if msg := err.Error(); strings.Contains(msg, "hunter2") || !strings.Contains(msg, "password=[redacted:secret]") || !strings.Contains(msg, "Cannot find module") {
		t.Fatalf("stderr not surfaced or not scrubbed: %s", msg)
	}
}
