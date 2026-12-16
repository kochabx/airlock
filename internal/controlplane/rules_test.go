package controlplane

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

func locked(name, description string) ReviewedTool {
	t := ReviewedTool{Name: name, Description: description, InputSchema: map[string]any{"type": "object", "properties": map[string]any{"namespace": map[string]any{"type": "string"}}}}
	t.SHA256, _ = broker.Fingerprint(t.Descriptor())
	return t
}

func testLock() *ReviewedSet {
	return &ReviewedSet{Upstreams: map[string]ReviewedUpstream{
		"k8s-ro": {Tools: []ReviewedTool{locked("pods_list", "List pods."), locked("secrets_get", "Read a secret."), locked("events_list", "List events.")}},
		"k8s-rw": {Tools: []ReviewedTool{locked("pods_delete", "Delete a pod.\nDangerous."), locked("resources_scale", "Scale.")}},
	}}
}

func names(tools []Tool) []string {
	var out []string
	for _, t := range tools {
		out = append(out, t.Name)
	}
	slices.Sort(out)
	return out
}

func TestExpandRules(t *testing.T) {
	rules := []Rule{
		{Upstream: "k8s-ro", Match: []string{"*"}, Exclude: []string{"*secret*"}, Access: "read", Scope: "upstream"},
		{Upstream: "k8s-rw", Match: []string{"pods_delete"}, Access: "deny"},
		{Upstream: "k8s-rw", Match: []string{"*"}, Access: "write", Approval: true},
	}
	tools, _, err := ExpandRules(rules, testLock(), map[string]bool{"k8s-ro.events_list": true})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(tools); !slices.Equal(got, []string{"k8s-ro.pods_list", "k8s-rw.resources_scale"}) {
		t.Fatalf("exposed %v", got)
	}
	for _, tool := range tools {
		if tool.InputSchema["additionalProperties"] != false || tool.SchemaSHA256 == "" {
			t.Errorf("%s: schema not closed or not pinned", tool.Name)
		}
		if tool.Access == "write" && (!tool.Approval || !strings.Contains(tool.Impact, "resources_scale")) {
			t.Errorf("write rule attributes lost: %+v", tool)
		}
	}
	if tools, _, err := ExpandRules([]Rule{{Upstream: "db", Match: []string{"*"}, Access: "read"}}, testLock(), nil); err != nil || len(tools) != 0 {
		t.Fatalf("upstream with nothing approved yet: %v %v", tools, err)
	}
}

func TestLoadKeepsRulesForTheGateway(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("airlock.yaml", "stdio: {principal: p, agent: a}\nenvironment: staging\nupstreamsFile: upstreams.yaml\nexportsFile: exports.yaml\naudit: {stderr: true}\nstorage: {path: plans.db}\n")
	write("upstreams.yaml", "upstreams:\n  k8s-ro: {transport: http, endpoint: http://k8s-ro.mcp.svc:8080/mcp}\n  k8s-rw: {transport: http, endpoint: http://k8s-rw.mcp.svc:8080/mcp}\n")
	write("exports.yaml", "rules:\n  - {upstream: k8s-ro, match: ['*'], exclude: ['*secret*'], access: read, scope: upstream}\n  - {upstream: k8s-rw, match: ['*'], access: write, scope: upstream, approval: true}\n")
	cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
	if err != nil || len(cfg.Rules) != 2 || len(cfg.Tools) != 0 {
		t.Fatalf("rules must load unexpanded: %v %d", err, len(cfg.Tools))
	}
	if _, err := ExpandFromStore(&cfg, testLock()); err != nil {
		t.Fatal(err)
	}
	if got := names(cfg.Tools); !slices.Equal(got, []string{"k8s-ro.events_list", "k8s-ro.pods_list", "k8s-rw.pods_delete", "k8s-rw.resources_scale"}) {
		t.Fatalf("expanded %v", got)
	}
	write("airlock.yaml", "stdio: {principal: p, agent: a}\nenvironment: staging\nupstreamsFile: upstreams.yaml\nexportsFile: exports.yaml\nexportsLockFile: x.yaml\naudit: {stderr: true}\n")
	if _, err := Load(filepath.Join(dir, "airlock.yaml")); err == nil {
		t.Fatal("unknown exportsLockFile should be rejected")
	}
}

func TestDefaultStore(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	dir := writeFiles(t, map[string]string{"airlock.yaml": "stdio: {principal: p, agent: a}\nenvironment: staging\naudit: {stderr: true}\n" + upstreamsFile + exportsFile})
	cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Storage.IsSQLite() || cfg.Storage.Path != filepath.Join(os.Getenv("XDG_STATE_HOME"), "airlock", "airlock.db") {
		t.Fatalf("default storage: %q %q", cfg.Storage.ModeName(), cfg.Storage.Path)
	}
	const base = "stdio: {principal: p, agent: a}\nenvironment: staging\naudit: {stderr: true}\n"
	t.Setenv("AIRLOCK_TEST_DSN", "postgres://db/airlock")
	for extra, want := range map[string]string{
		"storage: {redis: {address: 'r:6379'}}\n":                                                     "storage.postgres",
		"storage: {postgres: {dsn: '${AIRLOCK_TEST_DSN}'}}\n":                                         "storage.redis",
		"storage: {path: x.db, postgres: {dsn: '${AIRLOCK_TEST_DSN}'}, redis: {address: 'r:6379'}}\n": "storage.path",
		"storage: {memory: true, path: x.db}\n":                                                       "storage.memory",
		"approval: {store: sqlite}\n":                                                                 "unknown object member name",
		"redis: {address: 'r:6379'}\n":                                                                "unknown object member name",
		"":                                                                                            "",
		"storage: {postgres: {dsn: '${AIRLOCK_TEST_DSN}'}, redis: {address: 'r:6379'}}\n": "",
	} {
		dir = writeFiles(t, map[string]string{"airlock.yaml": base + extra + upstreamsFile + exportsFile})
		_, err = Load(filepath.Join(dir, "airlock.yaml"))
		if want == "" {
			if err != nil {
				t.Errorf("%q: %v", extra, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want error containing %q, got %v", extra, want, err)
		}
	}
}

func TestRuleParamLocksExpand(t *testing.T) {
	rules := []Rule{{Upstream: "k8s-ro", Match: []string{"pods_*"}, Access: "read", ParamLocks: map[string]any{"namespace": "production"}}}
	tools, _, err := ExpandRules(rules, testLock(), nil)
	if err != nil || len(tools) == 0 {
		t.Fatal(tools, err)
	}
	for _, tool := range tools {
		if tool.ParamLocks["namespace"] != "production" {
			t.Fatalf("%s: locks not inherited: %v", tool.Name, tool.ParamLocks)
		}
	}
}
