package controlplane

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"airlock/internal/broker"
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

const mainFile = "principal: p\nagent: a\nenvironment: staging\nupstreamsFile: upstreams.yaml\nexportsFile: exports.yaml\naudit: {stderr: true}\n"

const upstreamsFile = "upstreams:\n  Grafana-Prod: {transport: http, endpoint: https://grafana.example/mcp, secret: '${TOKEN}'}\n"

const exportsFile = `tools:
  - name: grafana.query
    description: Query.
    upstream: Grafana-Prod
    tool: query_prometheus
    access: read
    scope: upstream
    timeoutSeconds: 10
    inputSchema:
      type: object
      properties:
        datasourceUid: {type: string, minLength: 1}
        queryType: {type: string, enum: [instant]}
      required: [datasourceUid]
      additionalProperties: false
`

func TestCamelCaseAndSchemaCasePreserved(t *testing.T) {
	dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
	cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.Upstreams["Grafana-Prod"]; !ok {
		t.Fatalf("backend name lowercased: %v", cfg.Upstreams)
	}
	schema := cfg.Tools[0].InputSchema
	props, _ := schema["properties"].(map[string]any)
	if schema["additionalProperties"] != false || props["datasourceUid"] == nil || props["queryType"] == nil || cfg.Tools[0].Timeout != 10 {
		t.Fatalf("schema case or fields lost: %#v", schema)
	}
	if cfg.Audit.Failure != "block" {
		t.Fatalf("default not applied: %q", cfg.Audit.Failure)
	}
}

func TestOldKeysAndMultipleDocumentsRejected(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"snake key in main":        {"airlock.yaml": mainFile + "audit_stderr: true\n", "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile},
		"snake key in tools":       {"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile, "exports.yaml": strings.Replace(exportsFile, "timeoutSeconds", "timeout_seconds", 1)},
		"snake key in backend":     {"airlock.yaml": mainFile, "upstreams.yaml": strings.Replace(upstreamsFile, "secret:", "secret_value:", 1), "exports.yaml": exportsFile},
		"two tools documents":      {"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile + "---\n" + exportsFile},
		"two backend documents":    {"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile + "---\n" + upstreamsFile, "exports.yaml": exportsFile},
		"old backends key":         {"airlock.yaml": strings.Replace(mainFile, "upstreamsFile: upstreams.yaml", "backendsFile: upstreams.yaml", 1), "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile},
		"old toolsFile key":        {"airlock.yaml": strings.Replace(mainFile, "exportsFile: exports.yaml", "toolsFile: exports.yaml", 1), "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile},
		"bad paramLockMode":        {"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile, "exports.yaml": strings.Replace(exportsFile, "    access: read\n", "    access: read\n    paramLockMode: relax\n", 1)},
		"old serversFile key":      {"airlock.yaml": strings.Replace(mainFile, "upstreamsFile:", "serversFile:", 1), "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile},
		"old capabilitiesFile":     {"airlock.yaml": strings.Replace(mainFile, "exportsFile:", "capabilitiesFile:", 1), "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile},
		"old capabilitiesLock":     {"airlock.yaml": mainFile + "capabilitiesLockFile: x.lock.yaml\n", "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile},
		"old servers key":          {"airlock.yaml": mainFile, "upstreams.yaml": strings.Replace(upstreamsFile, "upstreams:", "servers:", 1), "exports.yaml": exportsFile},
		"old url key":              {"airlock.yaml": mainFile, "upstreams.yaml": strings.Replace(upstreamsFile, "endpoint:", "url:", 1), "exports.yaml": exportsFile},
		"old server key":           {"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile, "exports.yaml": strings.Replace(exportsFile, "upstream: Grafana-Prod", "server: Grafana-Prod", 1)},
		"old backend scope":        {"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile, "exports.yaml": strings.Replace(exportsFile, "scope: upstream", "scope: backend", 1)},
		"old risk key":             {"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile, "exports.yaml": strings.Replace(exportsFile, "access: read", "risk: read", 1)},
		"old unknown access":       {"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile, "exports.yaml": strings.Replace(exportsFile, "access: read", "access: unknown", 1)},
		"old authToken":            {"airlock.yaml": mainFile + "authToken: '${T}'\n", "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile},
		"old approverToken":        {"airlock.yaml": mainFile + "approverToken: '${T}'\n", "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile},
		"old auditFile":            {"airlock.yaml": mainFile + "auditFile: a.jsonl\n", "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile},
		"old auditStderr":          {"airlock.yaml": mainFile + "auditStderr: true\n", "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile},
		"old auditFailure":         {"airlock.yaml": mainFile + "auditFailure: warn\n", "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile},
		"old top-level namespaces": {"airlock.yaml": mainFile + "namespaces: [orders]\n", "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile},
		"old oidc.uiClientId":      {"airlock.yaml": mainFile + oidcBase + "  uiClientId: console\n", "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile},
		"signature without key":    {"airlock.yaml": mainFile + "plugins: {requireSignature: true}\n", "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile},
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
	const httpMain = "environment: production\nlisten: 127.0.0.1:8080\naudit: {stderr: true}\nupstreamsFile: upstreams.yaml\nexportsFile: exports.yaml\n" +
		"approval: {store: sqlite, path: plans.db}\n" + oidcBase +
		"  groups:\n    sre: {roles: [sre], namespaces: ['*']}\n"
	dir := writeFiles(t, map[string]string{"airlock.yaml": httpMain, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
	if _, err := Load(filepath.Join(dir, "airlock.yaml")); err != nil {
		t.Fatalf("http+oidc without principal/agent/namespaces: %v", err)
	}
	memory := strings.Replace(httpMain, "approval: {store: sqlite, path: plans.db}\n", "", 1)
	dir = writeFiles(t, map[string]string{"airlock.yaml": memory, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
	if _, err := Load(filepath.Join(dir, "airlock.yaml")); err == nil || !strings.Contains(err.Error(), "sqlite or postgres") {
		t.Fatalf("HTTP mode with the memory store: %v", err)
	}
	noGroups := strings.Replace(httpMain, "  groups:\n    sre: {roles: [sre], namespaces: ['*']}\n", "", 1)
	dir = writeFiles(t, map[string]string{"airlock.yaml": noGroups, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
	if _, err := Load(filepath.Join(dir, "airlock.yaml")); err == nil {
		t.Fatal("oidc without groups accepted")
	}
	stdio := strings.Replace(httpMain, "listen: 127.0.0.1:8080\n", "", 1)
	dir = writeFiles(t, map[string]string{"airlock.yaml": stdio, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
	if _, err := Load(filepath.Join(dir, "airlock.yaml")); err == nil {
		t.Fatal("stdio mode accepted without principal and agent")
	}
}

func TestEnvironmentOverrides(t *testing.T) {
	dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
	t.Setenv("AIRLOCK_PRINCIPAL", "from-env")
	t.Setenv("AIRLOCK_AUDIT_FILE", "env-audit.jsonl")
	cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Principal != "from-env" || cfg.Audit.File != filepath.Join(dir, "env-audit.jsonl") {
		t.Fatalf("env overrides not applied: %q %q", cfg.Principal, cfg.Audit.File)
	}
}

func TestLockKeepsCamelCaseAndFingerprints(t *testing.T) {
	tool := LockedTool{Name: "pods_list", Description: "List.", Annotations: map[string]any{"readOnlyHint": true}, InputSchema: map[string]any{"type": "object", "properties": map[string]any{"labelSelector": map[string]any{"type": "string"}}, "additionalProperties": false}}
	tool.SHA256, _ = broker.Fingerprint(tool.Descriptor())
	file := filepath.Join(t.TempDir(), "exports.lock.yaml")
	if err := WriteLock(file, &Lock{Version: LockVersion, Upstreams: map[string]LockedUpstream{"K8s": {Tools: []LockedTool{tool}}}}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(file)
	for _, want := range []string{"inputSchema:", "labelSelector:", "readOnlyHint:", "additionalProperties:", "sha256:", "K8s:"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("lock file lacks %q:\n%s", want, raw)
		}
	}
	lock, err := ReadLock(file)
	if err != nil {
		t.Fatalf("lock with camelCase schema failed its own fingerprint check: %v", err)
	}
	if lock.Upstreams["K8s"].Tools[0].SHA256 != tool.SHA256 {
		t.Fatal("fingerprint changed in a round trip")
	}
}

func TestInlineConfiguration(t *testing.T) {
	inline := "principal: p\nagent: a\nenvironment: staging\naudit: {stderr: true}\n" + upstreamsFile + exportsFile
	dir := writeFiles(t, map[string]string{"airlock.yaml": inline})
	cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tools) != 1 || cfg.Tools[0].InputSchema["additionalProperties"] != false || cfg.Upstreams["Grafana-Prod"].Endpoint == "" {
		t.Fatalf("inline configuration not loaded: %+v", cfg.Tools)
	}
	if files := cfg.Files(); !slices.Equal(files, []string{filepath.Join(dir, "airlock.yaml")}) {
		t.Fatalf("inline config watches %v", files)
	}
	if cfg.ExportsLockFile != filepath.Join(dir, "airlock.lock.yaml") {
		t.Fatalf("inline lock path %q", cfg.ExportsLockFile)
	}
	for name, body := range map[string]string{
		"both backends": inline + "upstreamsFile: upstreams.yaml\n",
		"both tools":    inline + "exportsFile: exports.yaml\n",
		"no backends":   "principal: p\nagent: a\nenvironment: staging\naudit: {stderr: true}\n" + exportsFile,
		"no tools":      "principal: p\nagent: a\nenvironment: staging\naudit: {stderr: true}\n" + upstreamsFile,
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": body, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDataDocumentsKeepEveryKey(t *testing.T) {
	var data map[string]any
	if err := Decode([]byte("settings:\n  environment:\n    criticalQuorum: 2\n    night_write_block: {startHour: 22}\n"), &data); err != nil {
		t.Fatal(err)
	}
	env := data["settings"].(map[string]any)["environment"].(map[string]any)
	if env["criticalQuorum"] == nil || env["night_write_block"].(map[string]any)["startHour"] == nil {
		t.Fatalf("data keys changed: %v", env)
	}
}
