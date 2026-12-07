package app

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
)

// TestJITWindowEndToEnd: inside an active window a write that needs
// approval runs without it and is recorded for forensics; after revocation
// the same write needs approval again.
func TestJITWindowEndToEnd(t *testing.T) {
	cfg, err := controlplane.Load("../../examples/local-stdio/airlock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Storage = controlplane.Storage{Mode: controlplane.StorageMemory} // development mode: no enrolled TOTP
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("AIRLOCK_TEST_CHILD_MARKER", filepath.Join(dir, "closed"))
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	public, _, err := audit.GenerateForensicsKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Audit.ForensicsPublicKeyFile, cfg.Audit.ForensicsFile = filepath.Join(dir, "forensics.pub"), filepath.Join(dir, "forensics.jsonl")
	if err := os.WriteFile(cfg.Audit.ForensicsPublicKeyFile, []byte(public), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Upstreams["k8s"] = controlplane.Upstream{Command: executable, Args: []string{"-test.run=^TestMCPChild$"}, PassEnv: []string{"AIRLOCK_TEST_CHILD_MARKER", "GORACE"}}
	cfg.Tools = append(cfg.Tools, controlplane.Tool{
		Name: "k8s.scale", Description: "Scale a deployment.", Upstream: "k8s", Tool: "scale_deployment", Access: "write", Impact: "Changes replica count.", Approval: true,
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"namespace": map[string]any{"type": "string"}}, "additionalProperties": false},
	})
	var events bytes.Buffer
	gw, err := New(t.Context(), cfg, &audit.JSONL{Writer: &events}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	run := func(name, raw string) (*broker.Result, error) {
		return gw.Pipeline.Execute(t.Context(), &broker.Call{Kind: "tool", Name: name, RawArgs: []byte(raw), Timestamp: time.Now(), Principal: gw.Principal})
	}
	plan := func() map[string]any {
		t.Helper()
		result, err := run("k8s.scale", `{"namespace":"orders"}`)
		if err != nil || result.Outcome != "planned" {
			t.Fatalf("plan: %+v %v", result, err)
		}
		return result.Data.(map[string]any)
	}
	if plan()["requires_approval"] != true {
		t.Fatal("write did not need approval before the window")
	}
	desk := gw.GrantDesk()
	opts, _ := desk.GrantOptions(t.Context(), gw.Principal)
	if !slices.Contains(opts.Upstreams, "k8s") || !slices.Contains(opts.Environments, gw.Principal.Environment) {
		t.Fatalf("options from config: %+v", opts)
	}
	request := broker.GrantRequest{Environment: gw.Principal.Environment, Upstreams: []string{"k8s"}, TTLSeconds: 600, Reason: "INC-7"}
	id, err := desk.RequestGrant(t.Context(), request, gw.Principal)
	if err != nil {
		t.Fatal(err)
	}
	if err := desk.ApproveGrant(t.Context(), id, broker.Principal{Subject: "bob", Roles: []string{broker.RoleApprover}}, ""); err != nil {
		t.Fatal(err)
	}
	inWindow := plan()
	if inWindow["requires_approval"] != false {
		t.Fatalf("window did not waive approval: %v", inWindow)
	}
	executed, err := run(broker.ExecutePlanTool, `{"plan_id":"`+inWindow["plan_id"].(string)+`"}`)
	if err != nil || executed.Outcome != "submitted" {
		t.Fatalf("execute in window: %+v %v", executed, err)
	}
	if !strings.Contains(events.String(), `"jit_grant":"`+id+`"`) {
		t.Fatalf("audit lacks the window: %s", events.String())
	}
	if raw, _ := os.ReadFile(cfg.Audit.ForensicsFile); len(raw) == 0 {
		t.Fatal("window call not recorded for forensics")
	}
	// A plan made inside the window cannot run after revocation.
	pending := plan()["plan_id"].(string)
	if err := desk.RevokeGrant(t.Context(), id, broker.Principal{Subject: "alice"}); err != nil {
		t.Fatal(err)
	}
	if _, err := run(broker.ExecutePlanTool, `{"plan_id":"`+pending+`"}`); err == nil {
		t.Fatal("plan from a revoked window executed without approval")
	}
	if plan()["requires_approval"] != true {
		t.Fatal("revoked window still waives approval")
	}
}
