package app

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/audit"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestGatewayMetrics(t *testing.T) {
	shutdown, handler, err := audit.StartTelemetry(t.Context(), audit.TelemetryOptions{Prometheus: true})
	if err != nil {
		t.Fatal(err)
	}
	defer shutdown(t.Context())
	_, path := writeConfig(t, opsTools)
	_, session, _ := start(t, path)
	if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.run", Arguments: map[string]any{"command": "uptime", "host": "web-stg"}}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	for _, want := range []string{`airlock_tool_calls_total{`, `tool="ops.run"`, `airlock_plans_unknown{`, `airlock_upstream_circuit_state{`, `upstream="ops"`} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}
