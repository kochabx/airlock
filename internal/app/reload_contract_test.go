package app

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestReloadContract: a reload that changes a restart-only setting or
// fails to build leaves the live generation serving unchanged, and the
// asset inventory and coarse limits apply without a restart.
func TestReloadContract(t *testing.T) {
	dir, path := writeConfig(t, opsTools)
	gw, session, _ := start(t, path)
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	base := string(raw)
	live := gw.Plane.Current()
	calls := live.Value.calls

	// A restart-only setting is refused by name, and nothing changes.
	write("airlock.yaml", strings.Replace(base, "environment: staging", "environment: prod", 1))
	if _, err := gw.Plane.Reload(t.Context()); err == nil || !strings.Contains(err.Error(), "environment") {
		t.Fatalf("restart-only change accepted: %v", err)
	}
	if gw.Plane.Current() != live {
		t.Fatal("refused reload swapped the runtime")
	}

	// A broken asset file fails the build; the old controls keep serving.
	write("airlock.yaml", base)
	write("assets.yaml", "assets: [not, a, map\n")
	if _, err := gw.Plane.Reload(t.Context()); err == nil {
		t.Fatal("broken assets accepted")
	}
	if gw.Plane.Current() != live || gw.rt().calls != calls {
		t.Fatal("failed reload disturbed the live generation")
	}
	if got := toolNames(t, session); !slices.Contains(got, "ops.run") {
		t.Fatalf("tools lost after failed reload: %v", got)
	}

	// New assets and limits apply on reload.
	write("assets.yaml", "assets:\n  web-prod: {environment: prod, ownerTeam: sre, criticality: P1}\n  db-dr: {environment: dr, ownerTeam: dba, criticality: P1}\n")
	write("airlock.yaml", base+"limits:\n  maxCallsPerSession: 7\n")
	if _, err := gw.Plane.Reload(t.Context()); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !slices.Contains(gw.rt().calls.assetEnvs, "dr") {
		t.Fatalf("new inventory not live: %v", gw.rt().calls.assetEnvs)
	}
	if gw.rt().config.Limits.MaxCallsPerSession != 7 {
		t.Fatal("new limits not live")
	}
}
