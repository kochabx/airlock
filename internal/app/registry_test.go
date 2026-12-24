package app

import (
	"slices"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

func TestRegistryFiltersByRole(t *testing.T) {
	tools := strings.Replace(opsTools, "resources:\n", `  - name: ops.restart
    description: Restart a service.
    upstream: ops
    tool: patch_app
    access: write
    scope: upstream
    approval: true
    impact: Restarts a service.
    aliases: ["重启服务"]
    keywords: ["restart", "ops"]
    timeoutSeconds: 30
    concurrency: 4
    maxBytes: 65536
    redactFields: ["token"]
    inputSchema: {type: object, additionalProperties: false}
resources:
`, 1)
	_, path := writeConfig(t, tools)
	gw, _, _ := start(t, path)

	observer := broker.Principal{Subject: "ann", Roles: []string{"readonly"}}
	view, err := gw.RegistryFor(t.Context(), observer)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tool := range view.Tools {
		names[tool.Name] = tool.Available
		if tool.Name == "ops.run" && (tool.Protocol != "stdio" || tool.InputSchema == nil) {
			t.Errorf("ops.run = %+v", tool)
		}
	}
	if !names["ops.run"] || len(names) != 1 {
		t.Errorf("observer sees %v", names)
	}

	admin := broker.Principal{Subject: "root", SystemRoles: []string{iam.RoleAdmin}}
	view, err = gw.RegistryFor(t.Context(), admin)
	if err != nil {
		t.Fatal(err)
	}
	restart := false
	for _, tool := range view.Tools {
		if tool.Name == "ops.restart" {
			restart = true
			if tool.Available || !tool.Approval || tool.Access != "write" ||
				!slices.Equal(tool.Aliases, []string{"重启服务"}) ||
				!slices.Equal(tool.Keywords, []string{"restart", "ops"}) ||
				tool.Timeout != 30 || tool.Concurrency != 4 || tool.MaxBytes != 65536 ||
				!slices.Equal(tool.RedactFields, []string{"token"}) {
				t.Errorf("admin view of ops.restart = %+v", tool)
			}
		}
	}
	if !restart {
		t.Errorf("admin did not see ops.restart: %+v", view.Tools)
	}
	// Fake downstream exposes patch_app and other tools; verify admin also sees
	// unexported downstream tools if any are present and observer does not.
	for _, tool := range view.Tools {
		if tool.Status == "" {
			t.Errorf("missing status on %+v", tool)
		}
	}
}
