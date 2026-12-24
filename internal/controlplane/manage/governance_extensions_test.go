package manage_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/sqlstore"
)

func TestGovernanceListsIncludeStaticConfig(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, filepath.Join(t.TempDir(), "gov-static.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	store, err := sqlstore.OpenGovernance(ctx, db)
	if err != nil {
		t.Fatal(err)
	}

	enforceDir := t.TempDir()
	shadowDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(enforceDir, "custom.rego"), []byte("package airlock.custom.one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(enforceDir, "custom_test.rego"), []byte("package airlock.custom.one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shadowDir, "shadow_rule.rego"), []byte("package airlock.custom.two\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	staticCfg := controlplane.Config{
		LLM: &controlplane.LLM{
			Routes: map[string]controlplane.LLMRoute{
				"default": {Targets: []controlplane.LLMTarget{{Provider: "openai", Model: "gpt-4o"}}},
			},
		},
		A2A: &controlplane.A2A{
			Agents: map[string]controlplane.A2AAgent{
				"helper": {Endpoint: "https://a2a.example.com", Access: "read"},
			},
		},
		Policy: controlplane.Policy{
			Directory: enforceDir,
			ShadowDir: shadowDir,
		},
	}
	staticCfg.Agent.Calls.Composites = []protocol.Composite{
		{Name: "gateway.composite.demo", Description: "Demo"},
	}

	svc := &manage.GovernanceService{
		Store:     store,
		StaticCfg: func() controlplane.Config { return staticCfg },
		LiveCfg:   func() *controlplane.Config { return &staticCfg },
	}

	routes, err := svc.ListLLMRoutes(ctx)
	if err != nil || len(routes) != 1 || routes[0].Name != "default" || routes[0].Source != "static" {
		t.Fatalf("ListLLMRoutes = %+v, err=%v", routes, err)
	}
	agents, err := svc.ListA2AAgents(ctx)
	if err != nil || len(agents) != 1 || agents[0].Name != "helper" || agents[0].Source != "static" {
		t.Fatalf("ListA2AAgents = %+v, err=%v", agents, err)
	}
	composites, err := svc.ListComposites(ctx)
	if err != nil || len(composites) != 1 || composites[0].Name != "gateway.composite.demo" || composites[0].Source != "static" {
		t.Fatalf("ListComposites = %+v, err=%v", composites, err)
	}
	policies, err := svc.ListCustomPolicies(ctx)
	if err != nil || len(policies) != 2 {
		t.Fatalf("ListCustomPolicies = %+v, err=%v", policies, err)
	}
	if policies[0].Name != "custom" || policies[0].Mode != "enforce" || policies[0].Source != "static" || policies[0].TestRego == "" {
		t.Fatalf("unexpected enforce static policy: %+v", policies[0])
	}
	if policies[1].Name != "shadow_rule" || policies[1].Mode != "shadow" || policies[1].Source != "static" {
		t.Fatalf("unexpected shadow static policy: %+v", policies[1])
	}
}
