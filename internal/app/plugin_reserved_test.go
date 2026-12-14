package app

import (
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/controlplane"
)

// P0-10: a plugin may not be granted any credential the configuration
// reads, nor a gateway (AIRLOCK_*) variable.
func TestApplyPluginsRefusesGatewayCredentials(t *testing.T) {
	token, err := controlplane.ParseSecret("${VAULT_TOKEN}")
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"VAULT_TOKEN", "AIRLOCK_SOMETHING"} {
		var cfg controlplane.Config
		cfg.Secrets.Vault = &controlplane.Vault{Address: "https://vault", Token: token}
		cfg.Plugins.Items = map[string]controlplane.PluginGrant{"p": {Credentials: map[string]string{"X": source}}}
		if _, _, err := ApplyPlugins(cfg); err == nil || !strings.Contains(err.Error(), "cannot be granted") {
			t.Fatalf("%s: err = %v", source, err)
		}
	}
}
