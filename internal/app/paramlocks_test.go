package app

import (
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestParamLocksEndToEnd: a declared lock shows up as const in tools/list,
// a foreign value is rejected (reject) or overwritten (override), and the
// upstream and the audit log see the effective arguments.
func TestParamLocksEndToEnd(t *testing.T) {
	_, path := writeConfig(t, `tools:
  - name: ops.strict
    description: Locked, reject.
    upstream: ops
    tool: run_command
    access: read
    scope: namespace
    paramLocks: {namespace: orders}
    inputSchema:
      type: object
      properties:
        namespace: {type: string}
        pod: {type: string}
      additionalProperties: false
  - name: ops.forced
    description: Locked, override.
    upstream: ops
    tool: run_command
    access: read
    scope: namespace
    paramLockMode: override
    paramLocks: {namespace: orders}
    inputSchema:
      type: object
      properties:
        namespace: {type: string}
        pod: {type: string}
      additionalProperties: false
`)
	_, session, auditLog := start(t, path)
	tools, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		schema, _ := tool.InputSchema.(map[string]any)
		properties, _ := schema["properties"].(map[string]any)
		namespace, _ := properties["namespace"].(map[string]any)
		if namespace["const"] != "orders" {
			t.Errorf("%s: namespace not const in tools/list: %v", tool.Name, schema)
		}
	}
	call := func(name string, args map[string]any) *mcp.CallToolResult {
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if r := call("ops.strict", map[string]any{"namespace": "kube-system", "pod": "x"}); !r.IsError || !strings.Contains(auditLog(), `"reason":"param_locked"`) || strings.Contains(text(r), "ran ") {
		t.Fatalf("reject mode reached the upstream: %s", text(r))
	}
	if r := call("ops.strict", map[string]any{"pod": "x"}); r.IsError || !strings.Contains(text(r), `\"namespace\":\"orders\"`) {
		t.Fatalf("omitted locked argument not filled in: %s", text(r))
	}
	r := call("ops.forced", map[string]any{"namespace": "kube-system", "pod": "x"})
	if r.IsError || !strings.Contains(text(r), `\"namespace\":\"orders\"`) || strings.Contains(text(r), "kube-system") {
		t.Fatalf("override mode did not overwrite: %s", text(r))
	}
	if !strings.Contains(auditLog(), `"tool":"ops.forced"`) || strings.Contains(auditLog(), "kube-system") {
		t.Fatalf("audit does not reflect the effective call: %s", auditLog())
	}
}
