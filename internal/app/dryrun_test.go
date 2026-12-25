package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestMCPDryRunAndStatus: policy demands dryRunFirst for writes; the MCP
// tool previews through dryRunArgs, the preview is redacted, and the
// configured statusTool settles the execution for reconciliation.
func TestMCPDryRunAndStatus(t *testing.T) {
	dir, path := writeConfig(t, "")
	if err := os.MkdirAll(filepath.Join(dir, "policy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "policy", "preview.rego"), []byte(`package airlock.custom.preview
import rego.v1
default decision := {"decision": "allow", "reasons": [], "obligations": {}}
decision := {"decision": "allow", "reasons": [], "obligations": {"dryRunFirst": true}} if input.access == "write"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	_ = os.WriteFile(path, append(raw, []byte("policy: {directory: policy}\napproval: {defaultRequireApproval: false}\n")...), 0o600)
	gw, session, _ := start(t, path)
	if _, _, _, err := gw.SyncCapabilities(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Capabilities.ApproveTool(t.Context(), "ops", "patch_app", "", &brokercp.ToolSpec{
		ExposedName: "ops.patch_app",
		Access:      "write",
		Scope:       "upstream",
		Impact:      "Patch application image",
		DryRunArgs:  map[string]any{"dryRun": "All"},
		StatusTool:  "op_status",
	}, "test", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Plane.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}

	planned, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.patch_app", Arguments: map[string]any{}})
	if err != nil || planned.IsError {
		t.Fatalf("plan: %v %v", text(planned), err)
	}
	data := planned.StructuredContent.(map[string]any)
	preview, _ := data["dry_run"].(string)
	if !strings.Contains(preview, "would set image v2") || strings.Contains(preview, "hunter2") {
		t.Fatalf("dry run preview missing or unredacted: %q", preview)
	}
	id := data["plan_id"].(string)
	executed, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "gateway.execute_plan", Arguments: map[string]any{"plan_id": id}})
	if err != nil || executed.IsError {
		t.Fatalf("execute: %v %v", text(executed), err)
	}
	plan, err := gw.Plans.Get(t.Context(), id)
	if err != nil || plan.ExecutionID != "op-1" {
		t.Fatalf("execution id not recorded: %+v %v", plan, err)
	}
	if state, err := gw.status(t.Context(), plan); err != nil || state != plans.Succeeded {
		t.Fatalf("status tool: %q %v", state, err)
	}
}
