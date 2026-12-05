package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"airlock/internal/controlplane"
)

// TestRecoverAccount: the CLI recovery resets a local user's password or
// TOTP straight in the database, ends their sessions and is audited first.
func TestRecoverAccount(t *testing.T) {
	dir, path := writeConfig(t, opsTools)
	cfg, err := controlplane.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	store, closeStore, err := OpenAccounts(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeStore() }()
	before, err := store.Bootstrap(ctx, "root", "first password!")
	if err != nil {
		t.Fatal(err)
	}

	temp, err := RecoverAccount(ctx, cfg, store, ResetPassword, "root", "cli:ops")
	if err != nil || temp == "" {
		t.Fatalf("reset password: %q %v", temp, err)
	}
	u, err := store.CheckPassword(ctx, "root", temp)
	if err != nil || !u.MustChangePassword || u.Generation <= before.Generation {
		t.Fatalf("temporary password: %+v %v", u, err)
	}
	if _, err := RecoverAccount(ctx, cfg, store, ResetTOTP, "root", "cli:ops"); err != nil {
		t.Fatalf("reset totp: %v", err)
	}
	if u, _ := store.Get(ctx, "root"); u.TOTPEnrolled {
		t.Fatal("TOTP still enrolled")
	}
	if _, err := RecoverAccount(ctx, cfg, store, ResetPassword, "nobody", "cli:ops"); err == nil {
		t.Fatal("unknown user accepted")
	}

	trail, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"account_reset_password", "account_reset_totp"} {
		if !strings.Contains(string(trail), `"tool":"`+tool+`"`) || !strings.Contains(string(trail), "cli:ops") {
			t.Errorf("audit lacks %s: %s", tool, trail)
		}
	}
}
