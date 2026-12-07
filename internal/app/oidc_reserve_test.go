package app

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/storage/accounts"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

type fixedAuthN struct{ subject string }

func (f fixedAuthN) Authenticate(context.Context, string, map[string]string) (broker.Principal, error) {
	return broker.Principal{Subject: f.subject}, nil
}

// TestOIDCCannotTakeOverReservedSubjects: an OIDC token never acts as a
// service account, nor as any deleted account whose name stays reserved.
func TestOIDCCannotTakeOverReservedSubjects(t *testing.T) {
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "acc.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	users, err := accounts.Open(t.Context(), db, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := users.CreateService(t.Context(), "bot", accounts.Profile{Roles: []string{"deployer"}, Environments: []string{"prod"}}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := users.CreateService(t.Context(), "oldbot", accounts.Profile{Roles: []string{"deployer"}, Environments: []string{"prod"}}, false); err != nil {
		t.Fatal(err)
	}
	if err := users.Delete(t.Context(), "oldbot"); err != nil {
		t.Fatal(err)
	}
	for subject, ok := range map[string]bool{"bot": false, "oldbot": false, "alice": true} {
		_, err := accountOIDC{inner: fixedAuthN{subject}, users: users}.Authenticate(t.Context(), "t", nil)
		if (err == nil) != ok {
			t.Errorf("%s: err=%v, want ok=%v", subject, err, ok)
		}
	}
}
