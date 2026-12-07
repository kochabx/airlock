package app

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestRouteByArg: one exposed tool reaches two servers by argument. The
// routing argument is a required enum, policy sees the target's environment
// instead of the caller's, and the argument is stripped before forwarding.
func TestRouteByArg(t *testing.T) {
	dir, path := writeConfig(t, `rules:
  - name: ops-route
    prefix: "fleet."
    routeByArg:
      arg: cluster
      strip: true
      targets:
        dev:  {upstream: ops, environment: staging}
        dev2: {upstream: ops-prod, environment: staging}
        prod: {upstream: ops-prod, environment: production}
    match: ["run_command"]
    access: read
    scope: upstream
`)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	servers := "upstreams:\n" +
		"  ops:\n    transport: stdio\n    command: " + executable + "\n    args: [\"-test.run=^TestMCPChild$\"]\n    passEnv: [AIRLOCK_TEST_CHILD_MARKER, GORACE, AIRLOCK_TEST_ID_DEV]\n" +
		"  ops-prod:\n    transport: stdio\n    command: " + executable + "\n    args: [\"-test.run=^TestMCPChild$\"]\n    passEnv: [AIRLOCK_TEST_CHILD_MARKER, GORACE, AIRLOCK_TEST_ID_PROD]\n"
	if err := os.WriteFile(filepath.Join(dir, "upstreams.yaml"), []byte(servers), 0o600); err != nil {
		t.Fatal(err)
	}
	// A custom layer that blocks production proves which environment policy saw.
	if err := os.MkdirAll(filepath.Join(dir, "policy"), 0o700); err != nil {
		t.Fatal(err)
	}
	rego := "package airlock.custom.routes\n\nimport rego.v1\n\ndefault decision := {\"decision\": \"allow\", \"reasons\": [], \"obligations\": {}}\n\ndecision := {\"decision\": \"deny\", \"reasons\": [\"production_blocked\"], \"obligations\": {}} if {\n\tinput.env == \"production\"\n\tinput.facts.route.target == \"prod\"\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "policy", "routes.rego"), []byte(rego), 0o600); err != nil {
		t.Fatal(err)
	}
	gateway, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(gateway, "policy:\n  directory: policy\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AIRLOCK_TEST_ID_DEV", "dev-server")
	t.Setenv("AIRLOCK_TEST_ID_PROD", "prod-server")
	approveAll(t, path)
	cfg, err := controlplane.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	store, closeStore, err := OpenReviews(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := approvedSet(t.Context(), store)
	closeStore()
	if err != nil {
		t.Fatal(err)
	}
	if len(lock.Upstreams["ops"].Tools) != 1 || len(lock.Upstreams["ops-prod"].Tools) != 1 {
		t.Fatalf("approvals do not cover every target: %+v", lock.Upstreams)
	}
	_, session, auditLog := start(t, path)

	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var routed *mcp.Tool
	for _, tool := range list.Tools {
		if tool.Name == "fleet.run_command" {
			routed = tool
		}
	}
	if routed == nil {
		t.Fatal("routed tool not exposed")
	}
	schema := routed.InputSchema.(map[string]any)
	cluster := schema["properties"].(map[string]any)["cluster"].(map[string]any)
	if !slices.Equal(cluster["enum"].([]any), []any{"dev", "dev2", "prod"}) || !slices.Contains(schema["required"].([]any), any("cluster")) {
		t.Fatalf("routing argument not injected: %v", schema)
	}

	call := func(args map[string]any) *mcp.CallToolResult {
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "fleet.run_command", Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	dev := call(map[string]any{"cluster": "dev"})
	if dev.IsError || !strings.Contains(text(dev), "on dev-server") || strings.Contains(text(dev), "cluster") {
		t.Fatalf("dev call not routed or argument not stripped: %s", text(dev))
	}
	other := call(map[string]any{"cluster": "dev2"})
	if other.IsError || !strings.Contains(text(other), "on prod-server") {
		t.Fatalf("dev2 call not routed to the second upstream: %s", text(other))
	}
	// The caller's own environment is staging; the prod target's trusted
	// environment is production, and that is what policy evaluates.
	if prod := call(map[string]any{"cluster": "prod"}); !prod.IsError {
		t.Fatalf("production target not evaluated as production: %s", text(prod))
	}
	if !strings.Contains(auditLog(), `"reason":"production_blocked"`) {
		t.Fatal("prod denial not audited with the route's environment")
	}
	for _, bad := range []map[string]any{{"cluster": "qa"}, {}} {
		if result := call(bad); !result.IsError || !strings.Contains(text(result), "schema") {
			t.Fatalf("invalid routing value accepted: %v -> %s", bad, text(result))
		}
	}
}
