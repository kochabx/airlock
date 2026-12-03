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

const mainFile = "principal: p\nagent: a\nenvironment: staging\nserversFile: servers.yaml\ncapabilitiesFile: capabilities.yaml\nnamespaces: [orders]\nauditStderr: true\n"

const serversFile = "servers:\n  Grafana-Prod: {transport: http, url: https://grafana.example/mcp, secretEnv: TOKEN}\n"

const capabilitiesFile = `tools:
  - name: grafana.query
    description: Query.
    server: Grafana-Prod
    tool: query_prometheus
    risk: read
    scope: backend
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
	dir := writeFiles(t, map[string]string{"gateway.yaml": mainFile, "servers.yaml": serversFile, "capabilities.yaml": capabilitiesFile})
	cfg, err := Load(filepath.Join(dir, "gateway.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.Servers["Grafana-Prod"]; !ok {
		t.Fatalf("backend name lowercased: %v", cfg.Servers)
	}
	schema := cfg.Tools[0].InputSchema
	props, _ := schema["properties"].(map[string]any)
	if schema["additionalProperties"] != false || props["datasourceUid"] == nil || props["queryType"] == nil || cfg.Tools[0].Timeout != 10 {
		t.Fatalf("schema case or fields lost: %#v", schema)
	}
	if cfg.AuditFailure != "block" {
		t.Fatalf("default not applied: %q", cfg.AuditFailure)
	}
}

func TestOldKeysAndMultipleDocumentsRejected(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"snake key in main":     {"gateway.yaml": strings.Replace(mainFile, "auditStderr", "audit_stderr", 1), "servers.yaml": serversFile, "capabilities.yaml": capabilitiesFile},
		"snake key in tools":    {"gateway.yaml": mainFile, "servers.yaml": serversFile, "capabilities.yaml": strings.Replace(capabilitiesFile, "timeoutSeconds", "timeout_seconds", 1)},
		"snake key in backend":  {"gateway.yaml": mainFile, "servers.yaml": strings.Replace(serversFile, "secretEnv", "secret_env", 1), "capabilities.yaml": capabilitiesFile},
		"two tools documents":   {"gateway.yaml": mainFile, "servers.yaml": serversFile, "capabilities.yaml": capabilitiesFile + "---\n" + capabilitiesFile},
		"two backend documents": {"gateway.yaml": mainFile, "servers.yaml": serversFile + "---\n" + serversFile, "capabilities.yaml": capabilitiesFile},
		"old backends key":      {"gateway.yaml": strings.Replace(mainFile, "serversFile: servers.yaml", "backendsFile: servers.yaml", 1), "servers.yaml": serversFile, "capabilities.yaml": capabilitiesFile},
		"old toolsFile key":     {"gateway.yaml": strings.Replace(mainFile, "capabilitiesFile: capabilities.yaml", "toolsFile: capabilities.yaml", 1), "servers.yaml": serversFile, "capabilities.yaml": capabilitiesFile},
		"signature without key": {"gateway.yaml": mainFile + "plugins: {requireSignature: true}\n", "servers.yaml": serversFile, "capabilities.yaml": capabilitiesFile},
	} {
		dir := writeFiles(t, files)
		if _, err := Load(filepath.Join(dir, "gateway.yaml")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEnvironmentOverrides(t *testing.T) {
	dir := writeFiles(t, map[string]string{"gateway.yaml": mainFile, "servers.yaml": serversFile, "capabilities.yaml": capabilitiesFile})
	t.Setenv("AIRLOCK_PRINCIPAL", "from-env")
	t.Setenv("AIRLOCK_AUDIT_FILE", "env-audit.jsonl")
	cfg, err := Load(filepath.Join(dir, "gateway.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Principal != "from-env" || cfg.AuditFile != filepath.Join(dir, "env-audit.jsonl") {
		t.Fatalf("env overrides not applied: %q %q", cfg.Principal, cfg.AuditFile)
	}
}

func TestLockKeepsCamelCaseAndFingerprints(t *testing.T) {
	tool := LockedTool{Name: "pods_list", Description: "List.", Annotations: map[string]any{"readOnlyHint": true}, InputSchema: map[string]any{"type": "object", "properties": map[string]any{"labelSelector": map[string]any{"type": "string"}}, "additionalProperties": false}}
	tool.SHA256, _ = broker.Fingerprint(tool.Descriptor())
	file := filepath.Join(t.TempDir(), "capabilities.lock.yaml")
	if err := WriteLock(file, &Lock{Version: LockVersion, Servers: map[string]LockedServer{"K8s": {Tools: []LockedTool{tool}}}}); err != nil {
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
	if lock.Servers["K8s"].Tools[0].SHA256 != tool.SHA256 {
		t.Fatal("fingerprint changed in a round trip")
	}
}

func TestInlineConfiguration(t *testing.T) {
	inline := "principal: p\nagent: a\nenvironment: staging\nnamespaces: [orders]\nauditStderr: true\n" + serversFile + capabilitiesFile
	dir := writeFiles(t, map[string]string{"gateway.yaml": inline})
	cfg, err := Load(filepath.Join(dir, "gateway.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tools) != 1 || cfg.Tools[0].InputSchema["additionalProperties"] != false || cfg.Servers["Grafana-Prod"].URL == "" {
		t.Fatalf("inline configuration not loaded: %+v", cfg.Tools)
	}
	if files := cfg.Files(); !slices.Equal(files, []string{filepath.Join(dir, "gateway.yaml")}) {
		t.Fatalf("inline config watches %v", files)
	}
	if cfg.CapabilitiesLockFile != filepath.Join(dir, "gateway.lock.yaml") {
		t.Fatalf("inline lock path %q", cfg.CapabilitiesLockFile)
	}
	for name, body := range map[string]string{
		"both backends": inline + "serversFile: servers.yaml\n",
		"both tools":    inline + "capabilitiesFile: capabilities.yaml\n",
		"no backends":   "principal: p\nagent: a\nenvironment: staging\nnamespaces: [orders]\nauditStderr: true\n" + capabilitiesFile,
		"no tools":      "principal: p\nagent: a\nenvironment: staging\nnamespaces: [orders]\nauditStderr: true\n" + serversFile,
	} {
		dir := writeFiles(t, map[string]string{"gateway.yaml": body, "servers.yaml": serversFile, "capabilities.yaml": capabilitiesFile})
		if _, err := Load(filepath.Join(dir, "gateway.yaml")); err == nil {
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
