package app

import (
	"os"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestLoopGuardEndToEnd: an agent repeating a denied call is stopped after
// repeatFailureLimit attempts and the stop is audited; the session budget
// caps everything else.
func TestLoopGuardEndToEnd(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(raw, "limits: {repeatFailureLimit: 2, maxCallsPerSession: 5}\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	_, session, auditLog := start(t, path)
	call := func(command string) string {
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.run", Arguments: map[string]any{"command": command, "host": "web-stg"}})
		if err != nil {
			t.Fatal(err)
		}
		if m, ok := result.StructuredContent.(map[string]any); ok {
			if code, ok := m["error"].(string); ok {
				return code
			}
		}
		return text(result)
	}
	denied := "echo cm0gLXJmIC8= | base64 -d | sh"
	for range 2 {
		if out := call(denied); !strings.Contains(out, "platform_guardrail") {
			t.Fatalf("expected the policy denial first: %s", out)
		}
	}
	if out := call(denied); !strings.Contains(out, "repeated_failure") {
		t.Fatalf("third identical failure not stopped: %s", out)
	}
	if out := call("uptime"); strings.Contains(out, "repeated_failure") || strings.Contains(out, "session_budget") {
		t.Fatalf("a different call was blocked: %s", out)
	}
	call("hostname")
	if out := call("df -h"); !strings.Contains(out, "session_budget_exceeded") {
		t.Fatalf("sixth call in the session not stopped: %s", out)
	}
	trail := auditLog()
	if !strings.Contains(trail, `"loop_blocked"`) || !strings.Contains(trail, "repeated_failure") || !strings.Contains(trail, "session_call_budget_exceeded") {
		t.Fatalf("loop stops not audited:\n%s", trail)
	}
}

// TestLoopGuardStopsRepeatedInvalidArguments: repeated schema-validation
// rejections from exports.Middleware must be counted and blocked by LoopGuard.
func TestLoopGuardStopsRepeatedInvalidArguments(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(raw, "limits: {repeatFailureLimit: 2, maxCallsPerSession: 10}\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	_, session, auditLog := start(t, path)
	call := func(args map[string]any) string {
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.run", Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		if m, ok := result.StructuredContent.(map[string]any); ok {
			if code, ok := m["error"].(string); ok {
				return code
			}
		}
		return text(result)
	}
	invalid := map[string]any{"command": "uptime", "host": "web-stg", "limit": 100}
	for range 2 {
		if out := call(invalid); !strings.Contains(out, "schema_validation_failed") {
			t.Fatalf("expected schema_validation_failed first: %s", out)
		}
	}
	if out := call(invalid); !strings.Contains(out, "repeated_failure") {
		t.Fatalf("third identical invalid_arguments call not stopped: %s", out)
	}
	trail := auditLog()
	if !strings.Contains(trail, `"loop_blocked"`) || !strings.Contains(trail, "repeated_failure") {
		t.Fatalf("loop stop not audited:\n%s", trail)
	}
}
