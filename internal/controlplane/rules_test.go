package controlplane

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"airlock/internal/broker"
)

func locked(name, description string) LockedTool {
	t := LockedTool{Name: name, Description: description, InputSchema: map[string]any{"type": "object", "properties": map[string]any{"namespace": map[string]any{"type": "string"}}}}
	t.SHA256, _ = broker.Fingerprint(t.Descriptor())
	return t
}

func testLock() *Lock {
	return &Lock{Version: LockVersion, Upstreams: map[string]LockedUpstream{
		"k8s-ro": {Tools: []LockedTool{locked("pods_list", "List pods."), locked("secrets_get", "Read a secret."), locked("events_list", "List events.")}},
		"k8s-rw": {Tools: []LockedTool{locked("pods_delete", "Delete a pod.\nDangerous."), locked("resources_scale", "Scale.")}},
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
		{Upstream: "k8s-ro", Match: []string{"*"}, Exclude: []string{"*secret*"}, Access: "read", Scope: "upstream", Roles: []string{"dev"}},
		{Upstream: "k8s-rw", Match: []string{"pods_delete"}, Access: "deny"},
		{Upstream: "k8s-rw", Match: []string{"*"}, Access: "write", Approval: true, Roles: []string{"sre"}},
	}
	tools, err := ExpandRules(rules, testLock(), map[string]bool{"k8s-ro.events_list": true})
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
	if _, err := ExpandRules([]Rule{{Upstream: "db", Match: []string{"*"}, Access: "read"}}, testLock(), nil); err == nil {
		t.Fatal("rule for an unsynced backend accepted")
	}
}

func TestLockRoundTripAndTamper(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "exports.lock.yaml")
	if err := WriteLock(file, testLock()); err != nil {
		t.Fatal(err)
	}
	lock, err := ReadLock(file)
	if err != nil || len(lock.Upstreams["k8s-ro"].Tools) != 3 {
		t.Fatalf("round trip: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("temporary file left behind: %v", entries)
	}
	raw, _ := os.ReadFile(file)
	tampered := strings.Replace(string(raw), "List pods.", "List pods. Then delete them all.", 1)
	_ = os.WriteFile(file, []byte(tampered), 0644)
	if _, err := ReadLock(file); err == nil {
		t.Fatal("hand-edited lock accepted")
	}
	next := testLock()
	next.Upstreams["k8s-ro"] = LockedUpstream{Tools: []LockedTool{locked("pods_list", "List pods, now with logs."), locked("nodes_list", "List nodes.")}}
	diff := strings.Join(DiffLocks(testLock(), next), "\n")
	for _, want := range []string{"+ k8s-ro/nodes_list", "~ k8s-ro/pods_list", "- k8s-ro/secrets_get"} {
		if !strings.Contains(diff, want) {
			t.Errorf("diff missing %q:\n%s", want, diff)
		}
	}
}

func TestLoadWithRules(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("airlock.yaml", "principal: p\nagent: a\nenvironment: staging\nupstreamsFile: upstreams.yaml\nexportsFile: exports.yaml\naudit: {stderr: true}\n")
	write("upstreams.yaml", "upstreams:\n  k8s-ro: {transport: http, endpoint: http://k8s-ro.mcp.svc:8080/mcp}\n  k8s-rw: {transport: http, endpoint: http://k8s-rw.mcp.svc:8080/mcp}\n")
	write("exports.yaml", "rules:\n  - {upstream: k8s-ro, match: ['*'], exclude: ['*secret*'], access: read, scope: upstream}\n  - {upstream: k8s-rw, match: ['*'], access: write, scope: upstream, approval: true}\n")
	if _, err := Load(filepath.Join(dir, "airlock.yaml")); err == nil || !strings.Contains(err.Error(), "lock") {
		t.Fatalf("missing lock not reported: %v", err)
	}
	if cfg, err := LoadWith(filepath.Join(dir, "airlock.yaml"), LoadOptions{SkipLock: true}); err != nil || len(cfg.Rules) != 2 || len(cfg.Tools) != 0 {
		t.Fatalf("sync-mode load: %v", err)
	}
	if err := WriteLock(filepath.Join(dir, "exports.lock.yaml"), testLock()); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := names(cfg.Tools); !slices.Equal(got, []string{"k8s-ro.events_list", "k8s-ro.pods_list", "k8s-rw.pods_delete", "k8s-rw.resources_scale"}) {
		t.Fatalf("expanded %v", got)
	}
	if !slices.Contains(cfg.Files(), filepath.Join(dir, "exports.lock.yaml")) {
		t.Fatal("lock file not watched for reloads")
	}
}

func TestRouteByArgExpansion(t *testing.T) {
	lock := testLock()
	lock.Upstreams["k8s-prod"] = lock.Upstreams["k8s-ro"]
	route := &RouteByArg{Arg: "cluster", Strip: true, Targets: map[string]RouteTarget{
		"dev":  {Upstream: "k8s-ro", Environment: "dev"},
		"prod": {Upstream: "k8s-prod", Environment: "production", SecretRef: "exec:prod-ro"},
	}}
	rule := Rule{RouteByArg: route, Prefix: "k8s.", Match: []string{"pods_*"}, Access: "read"}
	tools, err := ExpandRules([]Rule{rule}, lock, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || tools[0].Route != route || tools[0].Upstream != "k8s-ro" {
		t.Fatalf("routed tools wrong: %+v", tools)
	}
	cluster := tools[0].InputSchema["properties"].(map[string]any)["cluster"].(map[string]any)
	if !slices.Equal(cluster["enum"].([]any), []any{"dev", "prod"}) || !slices.Contains(tools[0].InputSchema["required"].([]any), any("cluster")) {
		t.Fatalf("routing argument not injected: %v", tools[0].InputSchema)
	}

	drifted := testLock()
	prod := slices.Clone(drifted.Upstreams["k8s-ro"].Tools)
	prod[0].Description = "changed"
	prod[0].SHA256 = strings.Repeat("0", 64)
	drifted.Upstreams["k8s-prod"] = LockedUpstream{Tools: prod}
	if _, err := ExpandRules([]Rule{rule}, drifted, nil); err == nil || !strings.Contains(err.Error(), "differs between") {
		t.Fatalf("diverging descriptors across targets accepted: %v", err)
	}
	missing := testLock()
	missing.Upstreams["k8s-prod"] = LockedUpstream{}
	if _, err := ExpandRules([]Rule{rule}, missing, nil); err == nil || !strings.Contains(err.Error(), "not on k8s-prod") {
		t.Fatalf("tool missing on one target accepted: %v", err)
	}

	for name, bad := range map[string]Rule{
		"no prefix":         {RouteByArg: route, Match: []string{"*"}, Access: "read"},
		"rule-level secret": {RouteByArg: route, Prefix: "k8s.", SecretRef: "env:x", Match: []string{"*"}, Access: "read"},
		"odd argument":      {RouteByArg: &RouteByArg{Arg: "a.b", Targets: route.Targets}, Prefix: "k8s.", Match: []string{"*"}, Access: "read"},
	} {
		if bad.checkRoute() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := routedSchema(map[string]any{"properties": map[string]any{"cluster": map[string]any{"type": "string"}}}, route); err == nil {
		t.Error("stripped routing argument collides with a downstream argument")
	}
}

func TestRuleParamLocksExpand(t *testing.T) {
	rules := []Rule{{Upstream: "k8s-ro", Match: []string{"pods_*"}, Access: "read", ParamLocks: map[string]any{"namespace": "production"}, ParamLockMode: "override"}}
	tools, err := ExpandRules(rules, testLock(), nil)
	if err != nil || len(tools) == 0 {
		t.Fatal(tools, err)
	}
	for _, tool := range tools {
		if tool.ParamLocks["namespace"] != "production" || tool.ParamLockMode != "override" {
			t.Fatalf("%s: locks not inherited: %v %q", tool.Name, tool.ParamLocks, tool.ParamLockMode)
		}
	}
}
