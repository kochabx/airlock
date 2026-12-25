package app

import (
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/dataplane/audit"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestGatewayMetrics(t *testing.T) {
	shutdown, handler, err := audit.StartTelemetry(t.Context(), audit.TelemetryOptions{Prometheus: true})
	if err != nil {
		t.Fatal(err)
	}
	defer shutdown(t.Context())
	_, path := writeConfig(t, opsTools)
	gw, session, _ := start(t, path)
	if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.run", Arguments: map[string]any{"command": "uptime", "host": "web-stg"}}); err != nil {
		t.Fatal(err)
	}
	old := gw.Plane.Current().Version
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, []byte("policy: {guardrails: {sql_ddl: false}}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Plane.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, []byte("policy: {publicKeyFile: key.pem}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Plane.Sync(t.Context()); err == nil {
		t.Fatal("restart-only change succeeded")
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	if strings.Contains(body, old) || strings.Contains(body, `field="policy.guardrails.sql_ddl"`) {
		t.Fatal("metrics exported obsolete generation or unbounded security key")
	}
	for _, want := range []string{`airlock_tool_calls_total{`, `tool="ops.run"`, `airlock_plans_unknown{`,
		`airlock_upstream_circuit_state{`, `upstream="ops"`, `airlock_config_reload_last_success_timestamp`,
		`version="` + gw.Plane.Current().Version + `"`} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	for _, want := range []string{
		`(?m)^airlock_config_reload_last_successful(?:\{[^}]*\})? 0$`,
		`(?m)^airlock_config_reload_total\{[^}]*result="rejected"[^}]*source="admin"[^}]*\} 1$`,
		`(?m)^airlock_config_security_changes_total\{[^}]*field="policy.guardrails"[^}]*\} 1$`,
	} {
		if !regexp.MustCompile(want).MatchString(body) {
			for line := range strings.SplitSeq(body, "\n") {
				if strings.HasPrefix(line, "airlock_config_") {
					t.Log(line)
				}
			}
			t.Errorf("metrics lack %s", want)
		}
	}
}
