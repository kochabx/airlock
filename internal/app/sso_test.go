package app

import (
	"bytes"
	"encoding/hex"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/controlplane"

	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/sqlstore"
)

func TestConsoleAuth(t *testing.T) {
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "plans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	users, err := sqlstore.OpenAccounts(t.Context(), db, nil)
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
			ClientID: "console", Scopes: []string{"profile"},
			ClientSecret: controlplane.SecretFromEnv("SSO_TEST_SECRET"),
		}}
	cfg := controlplane.Config{PublicURL: "https://gw.example", OIDC: oidc, SecretKey: controlplane.SecretFromEnv("SSO_TEST_KEY")}
	t.Setenv("SSO_TEST_SECRET", "s3cret")
	t.Setenv("SSO_TEST_KEY", hex.EncodeToString(bytes.Repeat([]byte{9}, 32)))
	if _, err := users.Bootstrap(t.Context(), "root", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	auth, err = consoleAuth(t.Context(), cfg, gw, sink, slog.New(slog.DiscardHandler))
	if err != nil || auth.SSO == nil || auth.SSO.ClientSecret != "s3cret" || auth.SSO.OIDC.Groups["ops"].Roles[0] != "sre" ||
		len(auth.SessionKey) != 32 {
		t.Fatalf("SSO console: %v %+v", err, auth)
	}
	t.Setenv("SSO_TEST_KEY", "not-a-key")
	if _, err := consoleAuth(t.Context(), cfg, gw, sink, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "secretKey") {
		t.Fatalf("bad key accepted: %v", err)
	}
}
