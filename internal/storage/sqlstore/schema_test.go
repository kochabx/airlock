package sqlstore

import (
	"testing"

	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/sqldb/sqldbtest"
)

func TestSchemaMigrateFreshAndIdempotent(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("first migrate: %v", err)
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	for _, name := range []string{"tool_reviews", "upstreams", "governance", "roles", "exports"} {
		rev, err := ReadRevision(ctx, db, name)
		if err != nil || rev != "1" {
			t.Fatalf("revision %s = %q, err = %v", name, rev, err)
		}
	}
}

func TestRemoveEnvironmentMigration(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		testRemoveEnvironmentMigration(t, sqldb.SQLite, ":memory:")
	})
	t.Run("PostgreSQL", func(t *testing.T) {
		dsn := sqldbtest.PostgresDSN(t)
		if dsn == "" {
			t.Skip("PostgreSQL test DSN is unset")
		}
		testRemoveEnvironmentMigration(t, sqldb.Postgres, dsn)
	})
}

func testRemoveEnvironmentMigration(t *testing.T, driver, dsn string) {
	t.Helper()
	ctx := t.Context()
	db, err := sqldb.Open(ctx, driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx, migrations[:1]); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO airlock_assets (name, environment, owner_team, criticality, labels_json, updated_by, updated_unix)
		  VALUES ('db', 'prod', 'sre', 'P0', '{"env":"prod"}', 'admin', 1)`,
		`INSERT INTO airlock_settings (key, value_json, version, updated_by, updated_unix)
		  VALUES ('environment', '"prod"', 1, 'admin', 1), ('limits', '{}', 1, 'admin', 1)`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	var labels, owner, criticality string
	if err := db.QueryRowContext(ctx, `SELECT labels_json, owner_team, criticality FROM airlock_assets WHERE name = 'db'`).Scan(&labels, &owner, &criticality); err != nil {
		t.Fatal(err)
	}
	if labels != `{"env":"prod"}` || owner != "sre" || criticality != "P0" {
		t.Fatalf("asset metadata changed: %q %q %q", labels, owner, criticality)
	}
	var key string
	if err := db.QueryRowContext(ctx, `SELECT key FROM airlock_settings ORDER BY key`).Scan(&key); err != nil || key != "limits" {
		t.Fatalf("remaining settings: %q, %v", key, err)
	}
	var oldColumn string
	if err := db.QueryRowContext(ctx, `SELECT environment FROM airlock_assets`).Scan(&oldColumn); err == nil {
		t.Fatal("legacy column survived migration")
	}
}
