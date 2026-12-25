package controlplane

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const mainFile = "stdio: {principal: p, agent: a}\nupstreamsFile: upstreams.yaml\naudit: {stderr: true}\n"

const upstreamsFile = "upstreams:\n  Grafana-Prod: {transport: http, endpoint: https://grafana.example/mcp, secretRef: 'env:TOKEN'}\n"

func TestCamelCasePreserved(t *testing.T) {
	dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile})
	cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.Upstreams["Grafana-Prod"]; !ok {
		t.Fatalf("backend name lowercased: %v", cfg.Upstreams)
	}
	if cfg.Audit.Failure != "block" {
		t.Fatalf("default not applied: %q", cfg.Audit.Failure)
	}
}

func TestOldKeysAndMultipleDocumentsRejected(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"snake key in main":        {"airlock.yaml": mainFile + "audit_stderr: true\n", "upstreams.yaml": upstreamsFile},
		"snake key in backend":     {"airlock.yaml": mainFile, "upstreams.yaml": strings.Replace(upstreamsFile, "secretRef:", "secret_value:", 1)},
		"two backend documents":    {"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile + "---\n" + upstreamsFile},
		"old backends key":         {"airlock.yaml": strings.Replace(mainFile, "upstreamsFile: upstreams.yaml", "backendsFile: upstreams.yaml", 1), "upstreams.yaml": upstreamsFile},
		"removed exportsFile key":  {"airlock.yaml": mainFile + "exportsFile: exports.yaml\n", "upstreams.yaml": upstreamsFile},
		"old serversFile key":      {"airlock.yaml": strings.Replace(mainFile, "upstreamsFile:", "serversFile:", 1), "upstreams.yaml": upstreamsFile},
		"old servers key":          {"airlock.yaml": mainFile, "upstreams.yaml": strings.Replace(upstreamsFile, "upstreams:", "servers:", 1)},
		"old url key":              {"airlock.yaml": mainFile, "upstreams.yaml": strings.Replace(upstreamsFile, "endpoint:", "url:", 1)},
		"old authToken":            {"airlock.yaml": mainFile + "authToken: '${T}'\n", "upstreams.yaml": upstreamsFile},
		"old approverToken":        {"airlock.yaml": mainFile + "approverToken: '${T}'\n", "upstreams.yaml": upstreamsFile},
		"old auditFile":            {"airlock.yaml": mainFile + "auditFile: a.jsonl\n", "upstreams.yaml": upstreamsFile},
		"old auditStderr":          {"airlock.yaml": mainFile + "auditStderr: true\n", "upstreams.yaml": upstreamsFile},
		"old auditFailure":         {"airlock.yaml": mainFile + "auditFailure: warn\n", "upstreams.yaml": upstreamsFile},
		"old top-level namespaces": {"airlock.yaml": mainFile + "namespaces: [orders]\n", "upstreams.yaml": upstreamsFile},
		"old oidc.uiClientId":      {"airlock.yaml": mainFile + oidcBase + "  uiClientId: console\n", "upstreams.yaml": upstreamsFile},
		"signature without key":    {"airlock.yaml": mainFile + "plugins: {requireSignature: true}\n", "upstreams.yaml": upstreamsFile},
	} {
		dir := writeFiles(t, files)
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

const oidcBase = "oidc:\n  issuer: https://idp.example\n  audience: airlock\n  jwksUrl: https://idp.example/jwks\n"

// Over HTTP every caller authenticates as itself, so principal, agent and
// the gateway-wide namespaces are optional.
func TestHTTPModeNeedsNoStdioIdentity(t *testing.T) {
	const httpMain = "listen: 127.0.0.1:8080\naudit: {stderr: true}\nupstreamsFile: upstreams.yaml\n" +
		"storage: {path: plans.db}\n" + oidcBase +
		"  groups:\n    sre: {roles: [sre], scopes: {namespace: ['*']}}\n"
	dir := writeFiles(t, map[string]string{"airlock.yaml": httpMain, "upstreams.yaml": upstreamsFile})
	if _, err := Load(filepath.Join(dir, "airlock.yaml")); err != nil {
		t.Fatalf("http+oidc without principal/agent/namespaces: %v", err)
	}
	memory := strings.Replace(httpMain, "storage: {path: plans.db}\n", "storage: {memory: true}\n", 1)
	dir = writeFiles(t, map[string]string{"airlock.yaml": memory, "upstreams.yaml": upstreamsFile})
	if _, err := Load(filepath.Join(dir, "airlock.yaml")); err == nil || !strings.Contains(err.Error(), "storage") {
		t.Fatalf("HTTP mode with the memory store: %v", err)
	}
	noGroups := strings.Replace(httpMain, "  groups:\n    sre: {roles: [sre], scopes: {namespace: ['*']}}\n", "", 1)
	dir = writeFiles(t, map[string]string{"airlock.yaml": noGroups, "upstreams.yaml": upstreamsFile})
	if _, err := Load(filepath.Join(dir, "airlock.yaml")); err == nil {
		t.Fatal("oidc without groups accepted")
	}
	stdio := strings.Replace(httpMain, "listen: 127.0.0.1:8080\n", "", 1)
	dir = writeFiles(t, map[string]string{"airlock.yaml": stdio, "upstreams.yaml": upstreamsFile})
	if _, err := Load(filepath.Join(dir, "airlock.yaml")); err == nil {
		t.Fatal("stdio mode accepted without principal and agent")
	}
}

func TestEnvironmentOverrides(t *testing.T) {
	dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile})
	t.Setenv("AIRLOCK_PRINCIPAL", "from-env")
	t.Setenv("AIRLOCK_AUDIT_FILE", "env-audit.jsonl")
	t.Setenv("AIRLOCK_LIMITS_PER_PRINCIPAL", "42")
	t.Setenv("AIRLOCK_LIMITS_LOOP_GUARD", "true")
	t.Setenv("AIRLOCK_TRUSTED_PROXIES", "10.0.0.0/8, 127.0.0.1")
	t.Setenv("AIRLOCK_SECRET_KEY", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	t.Setenv("AIRLOCK_METRICS_LISTEN", "127.0.0.1:9091")
	cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Stdio.Principal != "from-env" || cfg.Audit.File != filepath.Join(dir, "env-audit.jsonl") {
		t.Fatalf("env overrides not applied: %q %q", cfg.Stdio.Principal, cfg.Audit.File)
	}
	if cfg.Limits.PerPrincipal != 42 || !cfg.Limits.LoopGuard {
		t.Fatalf("limits overrides not applied: %+v", cfg.Limits)
	}
	if !slices.Equal(cfg.TrustedProxies, []string{"10.0.0.0/8", "127.0.0.1"}) {
		t.Fatalf("slice override not applied: %v", cfg.TrustedProxies)
	}
	if cfg.SecretKey.Env() != "AIRLOCK_SECRET_KEY" {
		t.Fatalf("secretKey override not applied: %q", cfg.SecretKey.Env())
	}
	if cfg.Metrics == nil || cfg.Metrics.Listen != "127.0.0.1:9091" {
		t.Fatalf("nil pointer struct override not applied: %+v", cfg.Metrics)
	}
}

func TestInlineConfiguration(t *testing.T) {
	inline := "stdio: {principal: p, agent: a}\naudit: {stderr: true}\n" + upstreamsFile
	dir := writeFiles(t, map[string]string{"airlock.yaml": inline})
	cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Upstreams["Grafana-Prod"].Endpoint == "" {
		t.Fatalf("inline configuration not loaded: %+v", cfg.Upstreams)
	}
	if files := cfg.Files(); !slices.Equal(files, []string{filepath.Join(dir, "airlock.yaml")}) {
		t.Fatalf("inline config watches %v", files)
	}
	// Durable sqlite storage allows starting an empty gateway (UI installs upstreams later).
	emptyDurable := "stdio: {principal: p, agent: a}\naudit: {stderr: true}\n"
	if _, err := Load(filepath.Join(writeFiles(t, map[string]string{"airlock.yaml": emptyDurable}), "airlock.yaml")); err != nil {
		t.Fatalf("empty durable config rejected: %v", err)
	}
	for name, body := range map[string]string{
		"both backends": inline + "upstreamsFile: upstreams.yaml\n",
		"no backends":   "stdio: {principal: p, agent: a}\nstorage: {memory: true}\naudit: {stderr: true}\n",
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": body, "upstreams.yaml": upstreamsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDataDocumentsKeepEveryKey(t *testing.T) {
	var data map[string]any
	if err := Decode([]byte("settings:\n  assets:\n    criticalQuorum: 2\n    night_write_block: {startHour: 22}\n"), &data); err != nil {
		t.Fatal(err)
	}
	assets := data["settings"].(map[string]any)["assets"].(map[string]any)
	if assets["criticalQuorum"] == nil || assets["night_write_block"].(map[string]any)["startHour"] == nil {
		t.Fatalf("data keys changed: %v", assets)
	}
}

func TestGuardrailConfigRequiresExplicitBooleanOverrides(t *testing.T) {
	for _, raw := range []string{
		"policy: {guardrails: {sql_ddl: null}}",
		"policy: {guardrails: {sql_ddl: 'false'}}",
	} {
		if err := Decode([]byte(raw), new(Config)); err == nil {
			t.Errorf("accepted non-boolean override %q", raw)
		}
	}
	var cfg Config
	if err := Decode([]byte("policy: {guardrails: {sql_ddl: false}}"), &cfg); err != nil {
		t.Fatal(err)
	}
	if enabled, exists := cfg.Policy.Guardrails["sql_ddl"]; !exists || enabled || !cfg.Approval.RequiresApprovalByDefault() {
		t.Fatalf("unexpected guardrail or approval configuration: %+v", cfg)
	}
}
