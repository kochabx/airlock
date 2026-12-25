package cliops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/controlplane"
)

func writeAccountTestConfig(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", dir)
	cfgPath := filepath.Join(dir, "airlock.yaml")
	body := "stdio: {principal: sre-bot, agent: test}\naudit:\n  file: audit.jsonl\n  hashChain: true\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, cfgPath
}

// TestRecoverAccount: the CLI recovery resets a local user's password or
// TOTP straight in the database, ends their sessions and is audited first.
func TestRecoverAccount(t *testing.T) {
	dir, path := writeAccountTestConfig(t)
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

// TestReissueSetupToken: while no administrator exists the CLI replaces the
// pending setup token (the old one stops working), audits first, and refuses
// once the administrator has been created.
func TestReissueSetupToken(t *testing.T) {
	dir, path := writeAccountTestConfig(t)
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
	if issued, err := store.IssueSetupToken(ctx, "logged-by-a-gone-replica", app.SetupTokenTTL); err != nil || !issued {
		t.Fatalf("issue: %v %v", issued, err)
	}

	token, err := ReissueSetupToken(ctx, cfg, store, "cli:ops")
	if err != nil || token == "" {
		t.Fatalf("reissue: %q %v", token, err)
	}
	if ok, _ := store.CheckSetupToken(ctx, token); !ok {
		t.Fatal("new token rejected")
	}
	if ok, _ := store.CheckSetupToken(ctx, "logged-by-a-gone-replica"); ok {
		t.Fatal("old token still accepted")
	}
	if issued, _ := store.IssueSetupToken(ctx, "another", app.SetupTokenTTL); issued {
		t.Fatal("a starting replica replaced the reissued token")
	}

	if _, err := store.Bootstrap(ctx, "root", "first password!"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReissueSetupToken(ctx, cfg, store, "cli:ops"); err == nil || !strings.Contains(err.Error(), "reset-password") {
		t.Fatalf("reissue after setup: %v", err)
	}

	trail, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(trail), `"tool":"account_setup_token"`) {
		t.Errorf("audit lacks account_setup_token: %s", trail)
	}
}
