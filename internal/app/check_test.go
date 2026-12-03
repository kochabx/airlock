package app

import (
	"bytes"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"airlock/internal/controlplane"
)

func checkStatus(r Report, name string) string {
	for _, c := range r.Checks {
		if c.Name == name {
			return c.Status
		}
	}
	return ""
}

func TestCheckHealthyConfig(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	report := Check(t.Context(), path)
	if !report.OK {
		t.Fatalf("healthy config failed: %+v", report.Checks)
	}
	for name, want := range map[string]string{"config": checkOK, "upstream ops": checkWarn, "approval store": checkWarn, "path auditFile": checkOK, "policy": checkOK} {
		if got := checkStatus(report, name); got != want {
			t.Errorf("%s = %q, want %q (%+v)", name, got, want, report.Checks)
		}
	}
	var out bytes.Buffer
	if err := report.Write(&out, false); err != nil || !strings.Contains(out.String(), "WARN") || !strings.Contains(out.String(), "fix: Pin descriptors") {
		t.Fatalf("text report wrong: %v\n%s", err, out.String())
	}
}

func TestCheckReportsEveryFailure(t *testing.T) {
	dir, path := writeConfig(t, opsTools)
	raw, _ := os.ReadFile(path)
	extra := "authToken: '${AIRLOCK_DOCTOR_MISSING}'\nlogFile: missing-dir/gateway.log\npolicy:\n  directory: policy\nredis:\n  address: 127.0.0.1:1\nsecrets:\n  exec:\n    broken: [\"false\"]\n"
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
	for _, name := range []string{"env", "path logFile", "redis", "upstream db", "credentials exec:broken", "policy tests"} {
		if got := checkStatus(report, name); got != checkFail {
			t.Errorf("%s = %q, want fail", name, got)
		}
	}
	for _, c := range report.Checks {
		if c.Status == checkFail && c.Hint == "" {
			t.Errorf("%s failed without a fix hint", c.Name)
		}
	}
	if report.OK || checkStatus(report, "upstream ops") != checkWarn {
		t.Fatalf("unexpected report: %+v", report.Checks)
	}
}

func TestCheckBadConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "airlock.yaml")
	if err := os.WriteFile(path, []byte("principal: x\naudit_file: a.jsonl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report := Check(t.Context(), path)
	if report.OK || len(report.Checks) != 1 || report.Checks[0].Status != checkFail || !strings.Contains(report.Checks[0].Hint, "camelCase") {
		t.Fatalf("bad config not reported: %+v", report.Checks)
	}
}

func TestCheckManagementPlaneWarning(t *testing.T) {
	admin := controlplane.SecretFromEnv("ADMIN")
	for name, c := range map[string]struct {
		cfg  controlplane.Config
		warn bool
	}{
		"stdio":                    {controlplane.Config{Environment: "production", AdminToken: admin}, false},
		"production shared port":   {controlplane.Config{Environment: "production", Listen: "127.0.0.1:8080", AdminToken: admin}, true},
		"exposed staging reviewer": {controlplane.Config{Environment: "staging", Listen: "0.0.0.0:8080", Reviewers: []controlplane.Identity{{Subject: "a"}}}, true},
		"exposed oidc":             {controlplane.Config{Environment: "staging", Listen: "0.0.0.0:8080", OIDC: &controlplane.OIDC{}}, true},
		"loopback dev":             {controlplane.Config{Environment: "staging", Listen: "127.0.0.1:8080", AdminToken: admin}, false},
		"agents only":              {controlplane.Config{Environment: "production", Listen: "0.0.0.0:8080"}, false},
		"split":                    {controlplane.Config{Environment: "production", Listen: "0.0.0.0:8443", AdminListen: "0.0.0.0:9443", AdminToken: admin}, false},
	} {
		d := &checker{cfg: c.cfg}
		d.managementPlane()
		got := checkStatus(d.report(), "management plane") == checkWarn
		if got != c.warn {
			t.Errorf("%s: warn = %v, want %v", name, got, c.warn)
		}
	}
}
