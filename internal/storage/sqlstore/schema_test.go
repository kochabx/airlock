package sqlstore

import (
	"testing"

	"github.com/kochabx/airlock/internal/storage/sqldb"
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
