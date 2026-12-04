package app

import (
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestManifestGuardrailsEndToEnd: a create_or_update style tool on a
// third-party MCP server cannot start a privileged pod or mount the host
// root; an ordinary manifest still goes through.
func TestManifestGuardrailsEndToEnd(t *testing.T) {
	_, path := writeConfig(t, `tools:
  - name: ops.apply
    description: Create or update a resource.
    upstream: ops
    tool: run_command
    access: read
    scope: upstream
    canonical: {kind: k8s_manifest, arg: resource}
    inputSchema:
      type: object
      properties:
        resource: {type: string}
      required: [resource]
      additionalProperties: false
`)
	_, session, auditLog := start(t, path)
	apply := func(manifest string) *mcp.CallToolResult {
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.apply", Arguments: map[string]any{"resource": manifest}})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	for manifest, reason := range map[string]string{
		"kind: Pod\nspec:\n  containers:\n  - name: x\n    securityContext: {privileged: true}\n": "privileged_container",
		"kind: Pod\nspec:\n  volumes:\n  - name: r\n    hostPath: {path: /}\n":                    "sensitive_host_path",
		`{"kind":"Pod","spec":{"hostPID":true}}`:                                                  "host_namespace",
	} {
		if r := apply(manifest); !r.IsError || !strings.Contains(auditLog(), `"reason":"`+reason+`"`) {
			t.Errorf("%s not stopped before the downstream: %s", reason, text(r))
		}
	}
	if r := apply("kind: Deployment\nspec:\n  replicas: 3\n  template:\n    spec:\n      containers:\n      - {name: web, image: web:v2}\n"); r.IsError {
		t.Fatalf("ordinary manifest rejected: %s", text(r))
	}
}

// TestQueryGuardrailsEndToEnd: a monitoring query tool rejects queries that
// would scan every series or months of data before the server sees them.
func TestQueryGuardrailsEndToEnd(t *testing.T) {
	_, path := writeConfig(t, `tools:
  - name: ops.promql
    description: Run a PromQL query.
    upstream: ops
    tool: run_command
    access: read
    scope: upstream
    canonical: {kind: promql, arg: expr}
    inputSchema:
      type: object
      properties:
        expr: {type: string}
      required: [expr]
      additionalProperties: false
`)
	_, session, auditLog := start(t, path)
	query := func(expr string) *mcp.CallToolResult {
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.promql", Arguments: map[string]any{"expr": expr}})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	for expr, reason := range map[string]string{
		`{__name__=~".*"}[30d]`:                              "canonicalize_rejected",
		`count({__name__=~".+"})`:                            "unbounded_query",
		`rate(http_requests_total{namespace="orders"}[30d])`: "query_range_too_large",
	} {
		if r := query(expr); !r.IsError || !strings.Contains(auditLog(), `"reason":"`+reason+`"`) {
			t.Errorf("%s not stopped (%s): %s", expr, reason, text(r))
		}
	}
	if r := query(`sum by (pod) (rate(container_cpu_usage_seconds_total{namespace="orders"}[5m]))`); r.IsError {
		t.Fatalf("scoped troubleshooting query rejected: %s", text(r))
	}
}

// TestRedisGuardrailsEndToEnd: case and spacing variants of dangerous Redis
// commands never reach a Redis MCP server; read-only troubleshooting does.
func TestRedisGuardrailsEndToEnd(t *testing.T) {
	_, path := writeConfig(t, `tools:
  - name: ops.redis
    description: Run a Redis command.
    upstream: ops
    tool: run_command
    access: read
    scope: upstream
    canonical: {kind: redis, arg: command}
    inputSchema:
      type: object
      properties:
        command: {type: string}
      required: [command]
      additionalProperties: false
`)
	_, session, _ := start(t, path)
	run := func(command string) *mcp.CallToolResult {
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.redis", Arguments: map[string]any{"command": command}})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	for _, bad := range []string{"flushAll", "  keys   *", "config  set maxmemory 1", "EvAl \"return 1\" 0", "DEBUG SLEEP 5", "SET k v", "replicaof host 6379"} {
		if r := run(bad); !r.IsError {
			t.Errorf("%q reached the server", bad)
		}
	}
	for _, ok := range []string{"GET user:1", "TTL user:1", "HGETALL user:1", "SCAN 0 MATCH user:* COUNT 100", "INFO memory"} {
		if r := run(ok); r.IsError {
			t.Errorf("%q rejected: %s", ok, text(r))
		}
	}
}
