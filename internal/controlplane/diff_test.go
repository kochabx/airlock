package controlplane

import (
	"strings"
	"testing"
)

func TestCheckReload(t *testing.T) {
	base := Config{Listen: "127.0.0.1:8080"}
	reloadable := base
	reloadable.Tools = []Tool{{Name: "x"}}
	reloadable.Limits.Global = 10
	reloadable.Egress.Allowlist.Keys = []string{"id"}
	reloadable.AssetsFile = "assets.yaml"
	if err := CheckReload(base, reloadable, nil); err != nil {
		t.Fatalf("reloadable change refused: %v", err)
	}
	restart := base
	restart.Listen = "0.0.0.0:8080"
	restart.Storage.Memory = true
	restart.Agent.Discovery.Mode = "search"
	err := CheckReload(base, restart, nil)
	if err == nil || !strings.Contains(err.Error(), "listen") || !strings.Contains(err.Error(), "storage") || !strings.Contains(err.Error(), "agent") {
		t.Fatalf("restart-only change accepted: %v", err)
	}
}

func TestDiffMapAndSecrets(t *testing.T) {
	current := Config{SecretKey: SecretFromEnv("OLD_KEY"), Upstreams: map[string]Upstream{"db1": {Endpoint: "https://before.example"}}}
	next := CloneConfig(current)
	next.SecretKey = SecretFromEnv("NEW_KEY")
	next.Upstreams["db1"] = Upstream{Endpoint: "https://after.example"}
	changes := Diff(current, next)
	if len(changes) != 2 {
		t.Fatalf("changes = %+v", changes)
	}
	byPath := map[string]Change{}
	for _, c := range changes {
		byPath[c.Path] = c
	}
	credential := byPath["secretKey"]
	if credential.Old != Redacted || credential.New != Redacted || credential.Reload != Restart || credential.DB {
		t.Fatalf("credential change = %+v", credential)
	}
	backend := byPath["upstreams.db1.endpoint"]
	if backend.Old != "https://before.example" || backend.New != "https://after.example" || backend.Reload != Hot || !backend.DB {
		t.Fatalf("upstream change = %+v", backend)
	}
	for _, update := range []Config{
		{Policy: Policy{BundleURL: "https://policy.example"}},
		{Policy: Policy{PublicKeyFile: "policy.pem"}},
		{Approval: Approval{Lark: &Lark{}}},
	} {
		if CheckReload(Config{}, update, nil) == nil {
			t.Fatalf("accepted restart change %+v", Diff(Config{}, update))
		}
	}
	if err := CheckReload(Config{}, Config{A2A: &A2A{}, LLM: &LLM{}}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestEffectiveConfigRedactsCredentials(t *testing.T) {
	cfg := Config{SecretKey: SecretFromEnv("MASTER_SECRET"), Runtime: &Runtime{Endpoint: "https://runner.example"}}
	effective, err := ProjectEffective("generation", cfg, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(effective.Config), "MASTER_SECRET") || !strings.Contains(string(effective.Config), Redacted) {
		t.Fatal("effective configuration exposed a credential")
	}
	changes, unverified, err := effective.CompareEffective(cfg)
	if err != nil || len(changes) != 0 || len(unverified) != 1 || unverified[0] != "secretKey" {
		t.Fatalf("changes = %+v, unverified = %v, error = %v", changes, unverified, err)
	}
	cfg.SecretKey = SecretString{}
	changes, _, err = effective.CompareEffective(cfg)
	if err != nil || len(changes) != 1 || CheckChanges(changes, nil) == nil {
		t.Fatalf("credential removal = %+v, %v", changes, err)
	}
}
