package app

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/storage/accounts"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func TestSessionKey(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	for _, raw := range []string{hex.EncodeToString(key), base64.StdEncoding.EncodeToString(key), base64.RawURLEncoding.EncodeToString(key), " " + hex.EncodeToString(key) + "\n"} {
		if got, err := sessionKey(raw); err != nil || !bytes.Equal(got, key) {
			t.Errorf("%q: %v", raw, err)
		}
	}
	for _, raw := range []string{"", "short", hex.EncodeToString(key[:16]), base64.StdEncoding.EncodeToString(append(key, 1))} {
		if _, err := sessionKey(raw); err == nil {
			t.Errorf("%q accepted", raw)
		}
	}
}

func TestConsoleAuth(t *testing.T) {
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "plans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	users, err := accounts.Open(t.Context(), db, nil)
	if err != nil {
		t.Fatal(err)
	}
	gw := &Gateway{Accounts: users}
	sink := &audit.JSONL{Writer: io.Discard}

	var logs bytes.Buffer
	auth, err := consoleAuth(t.Context(), controlplane.Config{}, gw, sink, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil || auth.SSO != nil || len(auth.SessionKey) != 32 {
		t.Fatalf("password-only console: %v %+v", err, auth)
	}
	for _, want := range []string{"random per-process key", "setupToken="} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %q: %s", want, logs.String())
		}
	}
	// A second replica finds the live token and does not print another.
	logs.Reset()
	if _, err := consoleAuth(t.Context(), controlplane.Config{}, gw, sink, slog.New(slog.NewTextHandler(&logs, nil))); err != nil ||
		strings.Contains(logs.String(), "setupToken=") || !strings.Contains(logs.String(), "another replica") {
		t.Fatalf("second replica: %v %s", err, logs.String())
	}

	oidc := &controlplane.OIDC{Issuer: "https://idp.example", Audience: "airlock", JWKSURL: "https://idp.example/jwks",
		Groups: map[string]controlplane.GroupGrant{"ops": {Roles: []string{"sre"}}},
		UI: &controlplane.ConsoleSSO{
			ClientID: "console", RedirectURL: "https://gw.example/ui/auth/callback", Scopes: []string{"profile"},
			ClientSecret: controlplane.SecretFromEnv("SSO_TEST_SECRET"),
		}}
	cfg := controlplane.Config{OIDC: oidc, Console: controlplane.Console{SessionKey: controlplane.SecretFromEnv("SSO_TEST_KEY")}}
	t.Setenv("SSO_TEST_SECRET", "s3cret")
	t.Setenv("SSO_TEST_KEY", hex.EncodeToString(bytes.Repeat([]byte{9}, 32)))
	if _, err := users.Bootstrap(t.Context(), "root", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	auth, err = consoleAuth(t.Context(), cfg, gw, sink, slog.New(slog.DiscardHandler))
	if err != nil || auth.SSO == nil || auth.SSO.ClientSecret != "s3cret" || auth.SSO.OIDC.Groups["ops"].Roles[0] != "sre" ||
		auth.SessionKey[0] != 9 {
		t.Fatalf("SSO console: %v %+v", err, auth)
	}
	t.Setenv("SSO_TEST_KEY", "not-a-key")
	if _, err := consoleAuth(t.Context(), cfg, gw, sink, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "console.sessionKey") {
		t.Fatalf("bad key accepted: %v", err)
	}
}
