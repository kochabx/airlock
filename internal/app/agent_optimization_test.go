package app

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestAgentOptimizationWithDownstreamMCP(t *testing.T) {
	_, path := writeConfig(t, `tools:
  - name: ops.read
    description: Read diagnostic data.
    upstream: ops
    tool: run_command
    access: read
    scope: namespace
    aliases: ["诊断"]
    paramLocks: {namespace: orders}
    contextArgs: {actor: subject}
    inputSchema:
      type: object
      properties:
        actor: {type: string}
        namespace: {type: string}
        payload: {type: string}
      required: [actor, namespace]
      additionalProperties: false
`)
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.WriteString(`
agent:
  discovery: {mode: search, compactDescriptions: true}
  responses:
    largeResults: {mode: artifact}
  calls:
    loopGuard: true
    composites:
      - name: gateway.composite.diagnostic
        description: Read three diagnostics in one request.
        inputSchema: {type: object}
        steps:
          - id: first
            tool: ops.read
            arguments: {payload: first}
          - id: second
            tool: ops.read
            dependsOn: [first]
            arguments: {payload: second}
          - id: third
            tool: ops.read
            dependsOn: [first]
            arguments: {payload: third}
        output:
          first: {$ref: /steps/first/data}
          second: {$ref: /steps/second/data}
          third: {$ref: /steps/third/data}
`)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("write config: %v %v", err, closeErr)
	}
	_, client, auditLog := start(t, path)
	call := func(name string, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		result, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil || result.IsError {
			t.Fatalf("%s failed: %v %v", name, result, err)
		}
		return result
	}
	if !strings.Contains(client.InitializeResult().Instructions, "read_artifact") {
		t.Fatalf("artifact guidance missing from server instructions: %q", client.InitializeResult().Instructions)
	}
	found := call("gateway.search_tools", map[string]any{"query": "诊断"})
	if strings.Contains(text(found), "read_artifact") {
		t.Fatalf("search results carry artifact guidance: %s", text(found))
	}
	tools, err := client.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	activated := false
	for _, tool := range tools.Tools {
		if tool.Name != "read_artifact" && strings.Contains(tool.Description, "read_artifact") {
			t.Fatalf("%s description carries artifact guidance: %q", tool.Name, tool.Description)
		}
		if tool.Name == "ops.read" {
			activated = true
			schema := tool.InputSchema.(map[string]any)
			if _, exposed := schema["properties"].(map[string]any)["actor"]; exposed {
				t.Fatal("caller context exposed")
			}
		}
	}
	if !activated {
		t.Fatal("discovery did not activate downstream tool")
	}
	result := call("ops.read", map[string]any{"payload": "one"})
	if !strings.Contains(text(result), "sre-bot") {
		t.Fatalf("subject not injected: %s", text(result))
	}
	result = call("gateway.composite.diagnostic", map[string]any{})
	if !strings.Contains(text(result), "first") || !strings.Contains(text(result), "second") || !strings.Contains(text(result), "third") {
		t.Fatalf("composite output missing: %s", text(result))
	}
	result = call("ops.read", map[string]any{"payload": strings.Repeat("diagnostic ", 1000)})
	envelope := result.StructuredContent.(map[string]any)
	id, ok := envelope["artifact_id"].(string)
	if !ok {
		t.Fatalf("missing artifact: %s", text(result))
	}
	if step, _ := envelope["next_step"].(string); !strings.Contains(step, "read_artifact") || envelope["structure"] == nil {
		t.Fatalf("artifact reference lacks guidance: %s", text(result))
	}
	page := call("read_artifact", map[string]any{"artifact_id": id, "operation": "read", "limit": 20})
	if !strings.Contains(text(page), "ran") {
		t.Fatalf("artifact query failed: %s", text(page))
	}
	if !strings.Contains(auditLog(), "gateway.composite.diagnostic") || !strings.Contains(auditLog(), "read_artifact") {
		t.Fatal("meta tool audit missing")
	}
}

func TestDiscoveryModeConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		wantSearch   bool
	}{
		{"full", "agent: {discovery: {mode: full}}\n", false},
		{"search", "agent: {discovery: {mode: search}}\n", true},
		{"other features keep full listing", "agent: {responses: {largeResults: {mode: artifact}}, calls: {loopGuard: true}}\n", false},
		{"omitted", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, path := writeConfig(t, opsTools)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(raw, tc.config...), 0600); err != nil {
				t.Fatal(err)
			}
			_, client, _ := start(t, path)
			result, err := client.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			var search, read bool
			for _, tool := range result.Tools {
				search = search || tool.Name == "gateway.search_tools"
				read = read || tool.Name == "ops.run"
			}
			if search != tc.wantSearch || read == tc.wantSearch {
				t.Fatalf("search listed=%t, ops.run listed=%t", search, read)
			}
		})
	}
}

// TestAgentSettingsReload: composites reload in place; every other agent
// setting shapes the server built at start and needs a restart.
func TestAgentSettingsReload(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	base, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	gw, _, _ := start(t, path)
	write := func(extra string) {
		t.Helper()
		if err := os.WriteFile(path, append(slices.Clone(base), extra...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`agent:
  calls:
    composites:
      - name: gateway.composite.ops
        description: Run one diagnostic.
        inputSchema: {type: object}
        steps:
          - id: run
            tool: ops.run
            arguments: {command: uptime, host: web-stg}
`)
	if _, err := gw.Plane.Reload(t.Context()); err != nil {
		t.Fatalf("composite change did not reload: %v", err)
	}
	write("agent: {discovery: {mode: search}}\n")
	if _, err := gw.Plane.Reload(t.Context()); err == nil || !strings.Contains(err.Error(), "restart") {
		t.Fatalf("discovery change reloaded without a restart: %v", err)
	}
}
