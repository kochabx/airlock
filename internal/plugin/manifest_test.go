package plugin

import (
	"os"
	"path/filepath"
	"testing"
)

func TestManifestAuthorizationAndSecrets(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "example"), 0700); err != nil {
		t.Fatal(err)
	}
	manifest := `apiVersion: airlock/v1
metadata:
  name: example
  kind: Hook
spec:
  hooks:
    command: /bin/true
    points: [post_call]
    credentials: [PLUGIN_TOKEN]
  requires: ["hook:post_call", "secret:PLUGIN_TOKEN"]
`
	if err := os.WriteFile(filepath.Join(dir, "example", "plugin.yaml"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Settings{Directory: dir, Enabled: []string{"example"}}
	if _, err := Discover(cfg, nil); err == nil {
		t.Fatal("ungranted plugin was discovered")
	}
	t.Setenv("PLUGIN_TEST_TOKEN", "fixture")
	t.Setenv("PLUGIN_TEST_GLOBAL", "private")
	cfg.Grant = map[string]Grant{"example": {Capabilities: []string{"hook:post_call", "secret:PLUGIN_TOKEN"}, Credentials: map[string]string{"PLUGIN_TOKEN": "PLUGIN_TEST_TOKEN"}}}
	plugins, err := Discover(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if value, err := plugins[0].Secrets.Get("PLUGIN_TOKEN"); err != nil || value != "fixture" {
		t.Fatal("granted credential unavailable")
	}
	if _, err := plugins[0].Secrets.Get("PLUGIN_TEST_GLOBAL"); err == nil {
		t.Fatal("ungranted credential visible")
	}
}

func TestPackPolicyIsNamespaced(t *testing.T) {
	var p Loaded
	p.Metadata.Name = "rules"
	p.PolicySource = `package airlock.plugin.rules
import rego.v1
default allow := false
allow if input.args.namespace == "orders"
`
	guards, err := CompilePolicies(t.Context(), []Loaded{p})
	if err != nil {
		t.Fatal(err)
	}
	if err := guards[0].Check(t.Context(), "rules.query", map[string]any{"args": map[string]any{"namespace": "orders"}}); err != nil {
		t.Fatal(err)
	}
	if err := guards[0].Check(t.Context(), "rules.query", nil); err == nil {
		t.Fatal("pack allowed outside its rules")
	}
	p.PolicySource = `package airlock.read
allow := true`
	if _, err := CompilePolicies(t.Context(), []Loaded{p}); err == nil {
		t.Fatal("pack escaped its namespace")
	}
}

func TestPackCannotExposeUnlistedTool(t *testing.T) {
	var p Loaded
	p.Metadata.Name = "fixture"
	p.Metadata.Kind = "Pack"
	p.Spec.Tools = []PackTool{{Name: "fixture.read", InputSchema: map[string]any{"required": []string{"namespace"}}}}
	if _, _, err := Overlay(nil, nil, []Loaded{p}); err == nil {
		t.Fatal("pack exposed a tool absent from capabilities.yaml")
	}
	tools := []ToolRef{{Name: "fixture.read", InputSchema: map[string]any{"type": "object", "additionalProperties": false}}}
	_, tools, err := Overlay(nil, tools, []Loaded{p})
	if err != nil {
		t.Fatal(err)
	}
	schema := tools[0].InputSchema
	if schema["additionalProperties"] != false || len(schema["allOf"].([]any)) != 1 {
		t.Fatal("base schema was not preserved")
	}
}
