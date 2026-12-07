package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

func TestRegistryFiltersByRole(t *testing.T) {
	tools := strings.Replace(opsTools, "resources:\n", `  - name: ops.restart
    description: Restart a service.
    upstream: ops
    tool: patch_app
    access: write
    scope: upstream
    approval: true
    roles: [sre]
    impact: Restarts a service.
    inputSchema: {type: object, additionalProperties: false}
resources:
`, 1)
	dir, path := writeConfig(t, tools)
	registry := "templates:\n  - {id: billing, title: Billing API, protocol: openapi, risk: high, roles: [sre], upstream: " +
		"{transport: openapi, endpoint: 'https://billing.example', openapi: {specFile: b.yaml, operations: [{id: listInvoices}]}}}\n" +
		"upstreams: {ops: {team: sre-core, category: hosts}}\n"
	if err := os.WriteFile(filepath.Join(dir, "registry.yaml"), []byte(registry), 0o600); err != nil {
		t.Fatal(err)
	}
	main, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(main, "registryFile: registry.yaml\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	gw, _, _ := start(t, path)

	observer := broker.Principal{Subject: "ann", Roles: []string{"readonly"}}
	view, err := gw.RegistryFor(t.Context(), observer)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tool := range view.Tools {
		names[tool.Name] = tool.Available
		if tool.Name == "ops.run" && (tool.Team != "sre-core" || tool.Protocol != "stdio" || tool.InputSchema == nil) {
			t.Errorf("ops.run = %+v", tool)
		}
	}
	if !names["ops.run"] || len(names) != 1 {
		t.Errorf("observer sees %v", names)
	}
	for _, tpl := range view.Templates {
		if tpl.ID == "billing" {
			t.Error("observer sees an sre-only template")
		}
		if tpl.ID == "kubernetes" && !strings.Contains(tpl.ExportsSnippet, "upstream: kubernetes") {
			t.Errorf("kubernetes snippet: %s", tpl.ExportsSnippet)
		}
	}
	if len(view.Templates) != 7 {
		t.Errorf("observer sees %d templates", len(view.Templates))
	}

	admin := broker.Principal{Subject: "root", Roles: []string{broker.RoleAdmin}}
	view, err = gw.RegistryFor(t.Context(), admin)
	if err != nil {
		t.Fatal(err)
	}
	restart := false
	for _, tool := range view.Tools {
		if tool.Name == "ops.restart" {
			restart = true
			if tool.Available || !tool.Approval || tool.Access != "write" {
				t.Errorf("admin view of ops.restart = %+v", tool)
			}
		}
	}
	if !restart || len(view.Templates) != 8 {
		t.Errorf("admin sees restart=%v, %d templates", restart, len(view.Templates))
	}
}
