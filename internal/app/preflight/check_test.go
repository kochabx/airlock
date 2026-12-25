package preflight

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/app"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func writeTestConfig(t *testing.T) (string, string) {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "test-ops", Version: "1.0.0"}, nil)
	srv.AddTool(&mcp.Tool{
		Name:        "run_command",
		Description: "Run a diagnostic command on a host.",
		InputSchema: map[string]any{
			"type":                 "object",
			"properties":           map[string]any{"command": map[string]any{"type": "string"}, "host": map[string]any{"type": "string"}},
			"required":             []string{"command", "host"},
			"additionalProperties": false,
		},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)

	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", dir)
	files := map[string]string{
		"airlock.yaml":   "stdio: {principal: sre-bot, agent: test, roles: [fixture]}\nroles:\n  fixture:\n    enabled: true\n    permissions: [{kind: tool, match: ['*']}]\nupstreamsFile: upstreams.yaml\nassetsFile: assets.yaml\naudit:\n  file: audit.jsonl\n  hashChain: true\n",
		"upstreams.yaml": "upstreams:\n  ops:\n    transport: http\n    endpoint: " + ts.URL + "\n",
		"assets.yaml":    "assets:\n  web-prod: {ownerTeam: sre, criticality: P1}\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, filepath.Join(dir, "airlock.yaml")
}

func checkStatus(r Report, name string) string {
	for _, c := range r.Checks {
		if c.Name == name {
			return c.Status
		}
	}
	return ""
}

func TestCheckHealthyConfig(t *testing.T) {
	_, path := writeTestConfig(t)
	report := Check(t.Context(), path)
	if !report.OK {
		t.Fatalf("healthy config failed: %+v", report.Checks)
	}
	for name, want := range map[string]string{"config": checkOK, "upstream ops": checkOK, "storage": checkOK, "path audit.file": checkOK, "policy": checkOK} {
		if got := checkStatus(report, name); got != want {
			t.Errorf("%s = %q, want %q (%+v)", name, got, want, report.Checks)
		}
	}
	var out bytes.Buffer
	if err := report.Write(&out, false); err != nil || !strings.Contains(out.String(), "OK") {
		t.Fatalf("text report wrong: %v\n%s", err, out.String())
	}
}

func TestCheckReportsEveryFailure(t *testing.T) {
	dir, path := writeTestConfig(t)
	t.Setenv("AIRLOCK_DOCTOR_DSN", "postgres://airlock@127.0.0.1:1/airlock?connect_timeout=1")
	raw, _ := os.ReadFile(path)
	extra := "secretKey: '${AIRLOCK_DOCTOR_MISSING}'\nlogFile: missing-dir/gateway.log\npolicy:\n  directory: policy\nstorage:\n  postgres: {dsn: '${AIRLOCK_DOCTOR_DSN}'}\n  redis:\n    address: 127.0.0.1:1\nsecrets:\n  exec:\n    broken: [\"false\"]\n"
	if err := os.WriteFile(path, append(raw, extra...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "policy"), 0o700); err != nil {
		t.Fatal(err)
	}
	rego := "package airlock.custom\n\nimport rego.v1\n\ntest_wrong if { 1 == 2 }\n"
	if err := os.WriteFile(filepath.Join(dir, "policy", "custom_test.rego"), []byte(rego), 0o600); err != nil {
		t.Fatal(err)
	}
	backends := filepath.Join(dir, "upstreams.yaml")
	b, _ := os.ReadFile(backends)
	b = append(b, "  db:\n    transport: http\n    endpoint: https://127.0.0.1:1/mcp\n    secretRef: exec:broken\n"...)
	if err := os.WriteFile(backends, b, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if broken := Check(t.Context(), path); broken.OK || broken.Failed() == 0 {
		t.Fatal("check passed a broken environment")
	} else if err := broken.Write(&out, true); err != nil {
		t.Fatal(err)
	}
	var report Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	for _, name := range []string{"env", "path logFile", "storage", "redis", "upstream db", "credentials exec:broken", "policy tests"} {
		if got := checkStatus(report, name); got != checkFail {
			t.Errorf("%s = %q, want fail", name, got)
		}
	}
	for _, c := range report.Checks {
		if c.Status == checkFail && c.Hint == "" {
			t.Errorf("%s failed without a fix hint", c.Name)
		}
	}
	if report.OK || checkStatus(report, "upstream ops") != checkOK {
		t.Fatalf("unexpected report: %+v", report.Checks)
	}
}

func TestCheckBadConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "airlock.yaml")
	if err := os.WriteFile(path, []byte("stdio: {principal: x}\naudit_file: a.jsonl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report := Check(t.Context(), path)
	if report.OK || len(report.Checks) != 1 || report.Checks[0].Status != checkFail || !strings.Contains(report.Checks[0].Hint, "camelCase") {
		t.Fatalf("bad config not reported: %+v", report.Checks)
	}
}

// TestCheckWarnsAboutPlaintextServers: http to another host is a warning,
// loopback http is not.
func TestCheckWarnsAboutPlaintextServers(t *testing.T) {
	dir, path := writeTestConfig(t)
	servers := filepath.Join(dir, "upstreams.yaml")
	b, _ := os.ReadFile(servers)
	b = append(b, "  remote:\n    transport: http\n    endpoint: http://mcp.internal.example:8080/mcp\n  sidecar:\n    transport: http\n    endpoint: http://127.0.0.1:8080/mcp\n"...)
	if err := os.WriteFile(servers, b, 0o600); err != nil {
		t.Fatal(err)
	}
	report := Check(t.Context(), path)
	if got := checkStatus(report, "transport remote"); got != checkWarn {
		t.Fatalf("remote plaintext = %q: %+v", got, report.Checks)
	}
	if got := checkStatus(report, "transport sidecar"); got != "" {
		t.Fatalf("loopback plaintext flagged: %q", got)
	}
	for _, c := range report.Checks {
		if c.Name == "transport remote" && !strings.Contains(c.Hint, "tls in airlock.yaml") {
			t.Fatalf("hint does not say how to turn on TLS: %q", c.Hint)
		}
	}
}

func TestCheckOpensSealedCapabilities(t *testing.T) {
	t.Setenv("AIRLOCK_TEST_SECRET_KEY", strings.Repeat("ab", 32))
	dir := t.TempDir()
	path := filepath.Join(dir, "airlock.yaml")
	cfgBody := "stdio: {principal: sre-bot, agent: test, roles: [fixture]}\n" +
		"secretKey: '${AIRLOCK_TEST_SECRET_KEY}'\n" +
		"storage: {path: airlock.db}\n" +
		"roles:\n" +
		"  fixture:\n" +
		"    enabled: true\n" +
		"    permissions: [{kind: tool, match: ['*']}]\n" +
		"audit:\n" +
		"  file: audit.jsonl\n"
	if err := os.WriteFile(path, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := controlplane.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	store, closeStore, err := app.OpenCatalog(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertToolSpec(t.Context(), "k8s", "pods_get", "k8s.pods_get", brokercp.ToolSpec{
		ExposedName: "k8s.pods_get",
		Access:      "read",
	}, "test", 0); err != nil {
		_ = closeStore()
		t.Fatal(err)
	}
	if err := closeStore(); err != nil {
		t.Fatal(err)
	}

	report := Check(t.Context(), path)
	if got := checkStatus(report, "catalog"); got != checkWarn {
		t.Fatalf("capabilities = %q, want %q (%+v)", got, checkWarn, report.Checks)
	}
	if !report.OK {
		t.Fatalf("expected healthy report with sealed capabilities, got %+v", report.Checks)
	}
}
