package controlplane

import (
	"strings"
	"testing"
)

func TestCheckReload(t *testing.T) {
	base := Config{Listen: "127.0.0.1:8080", Environment: "prod"}
	reloadable := base
	reloadable.Tools = []Tool{{Name: "x"}}
	reloadable.Limits.Global = 10
	reloadable.Egress.AllowKeys = []string{"id"}
	reloadable.AssetsFile = "assets.yaml"
	if err := CheckReload(base, reloadable); err != nil {
		t.Fatalf("reloadable change refused: %v", err)
	}
	restart := base
	restart.Listen = "0.0.0.0:8080"
	restart.Storage.Mode = StoragePostgres
	restart.Agent.Discovery.Mode = "search"
	err := CheckReload(base, restart)
	if err == nil || !strings.Contains(err.Error(), "listen") || !strings.Contains(err.Error(), "storage") || !strings.Contains(err.Error(), "agent") {
		t.Fatalf("restart-only change accepted: %v", err)
	}
}
