package schema

import (
	"airlock/internal/storage/sqldb"
	"path/filepath"
	"testing"
)

func TestAdoptUnversionedPlansPreservesRows(t *testing.T) {
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`CREATE TABLE airlock_plans (id TEXT PRIMARY KEY, state TEXT NOT NULL, owner TEXT NOT NULL, expires_unix BIGINT NOT NULL, created_unix BIGINT NOT NULL, version BIGINT NOT NULL, document TEXT NOT NULL)`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO airlock_plans VALUES ('existing', 'planned', 'admin', 1, 1, 1, 'keep')`)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := Migrate(t.Context(), db); err != nil {
			t.Fatal(err)
		}
	}
	var doc, card string
	if err := db.QueryRow(`SELECT document, lark_message_id FROM airlock_plans WHERE id='existing'`).Scan(&doc, &card); err != nil {
		t.Fatal(err)
	}
	if doc != "keep" || card != "" {
		t.Fatalf("legacy row changed: %q %q", doc, card)
	}
	if v, err := db.Version(t.Context()); err != nil || v != 1 {
		t.Fatalf("version: %d %v", v, err)
	}
}
