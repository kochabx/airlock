package sqldb

import (
	"database/sql"
	"errors"
	"testing"
)

func TestWithTxAndExecCAS(t *testing.T) {
	db, err := OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.ExecContext(t.Context(), `CREATE TABLE items (name TEXT PRIMARY KEY, version BIGINT NOT NULL)`); err != nil {
		t.Fatal(err)
	}

	errConflict := errors.New("conflict")
	err = db.WithTx(t.Context(), func(tx *sql.Tx) error {
		if err := db.ExecCAS(t.Context(), tx, `INSERT INTO items(name, version) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING`, errConflict, "a", 1); err != nil {
			return err
		}
		return db.ExecCAS(t.Context(), tx, `INSERT INTO items(name, version) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING`, errConflict, "a", 1)
	})
	if !errors.Is(err, errConflict) {
		t.Fatalf("got %v, want %v", err, errConflict)
	}

	// Rolled back on error, so table should still be empty.
	var count int
	if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM items`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("count=%d, want 0 after rollback", count)
	}

	if err := db.WithTx(t.Context(), func(tx *sql.Tx) error {
		return db.ExecCAS(t.Context(), tx, `INSERT INTO items(name, version) VALUES ($1, $2)`, errConflict, "a", 1)
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.ExecCAS(t.Context(), db, `UPDATE items SET version = version + 1 WHERE name = $1 AND version = $2`, errConflict, "a", 1); err != nil {
		t.Fatal(err)
	}
	if err := db.ExecCAS(t.Context(), db, `UPDATE items SET version = version + 1 WHERE name = $1 AND version = $2`, errConflict, "a", 1); !errors.Is(err, errConflict) {
		t.Fatalf("stale CAS got %v, want %v", err, errConflict)
	}
}

func TestNormalizePage(t *testing.T) {
	if l, o := NormalizePage(0, -5, 50, 200); l != 50 || o != 0 {
		t.Fatalf("got (%d,%d), want (50,0)", l, o)
	}
	if l, o := NormalizePage(500, 10, 50, 200); l != 200 || o != 10 {
		t.Fatalf("got (%d,%d), want (200,10)", l, o)
	}
}
