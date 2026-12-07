package sqldb

import (
	"path/filepath"
	"testing"
)

func TestRebind(t *testing.T) {
	sqlite := &DB{driver: SQLite}
	for in, want := range map[string]string{
		`SELECT * FROM t WHERE a = $1 AND b = $2`:   `SELECT * FROM t WHERE a = ?1 AND b = ?2`,
		`SELECT * FROM t WHERE ($1 = '' OR a = $1)`: `SELECT * FROM t WHERE (?1 = '' OR a = ?1)`,
		`SELECT '$1', "$2" FROM t WHERE a = $10`:    `SELECT '$1', "$2" FROM t WHERE a = ?10`,
		`SELECT 'it''s $1' FROM t WHERE a = $1`:     `SELECT 'it''s $1' FROM t WHERE a = ?1`,
	} {
		if got := sqlite.Rebind(in); got != want {
			t.Errorf("Rebind(%q) = %q, want %q", in, got, want)
		}
	}
	if pg := (&DB{driver: Postgres}); pg.Rebind(`a = $1`) != `a = $1` {
		t.Error("postgres query changed")
	}
}

func TestReusedPlaceholderRunsOnSQLite(t *testing.T) {
	db, err := OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(db.Rebind(`SELECT CASE WHEN $1 = '' OR $1 = 'x' THEN $2 ELSE 0 END`), "x", 7).Scan(&n); err != nil || n != 7 {
		t.Fatalf("reused placeholder: %d %v", n, err)
	}
}

func TestMigrateOnceAndRefuseNewer(t *testing.T) {
	db, err := OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	v1 := []Migration{{Version: 1, Statements: []string{`CREATE TABLE a (x BIGINT)`}}}
	for range 2 {
		if err := db.Migrate(t.Context(), v1); err != nil {
			t.Fatal(err)
		}
	}
	v2 := append(v1, Migration{Version: 2, Statements: []string{`CREATE TABLE b (x BIGINT)`}})
	if err := db.Migrate(t.Context(), v2); err != nil {
		t.Fatal(err)
	}
	if v, err := db.Version(t.Context()); err != nil || v != 2 {
		t.Fatalf("version %d %v", v, err)
	}
	if err := db.Migrate(t.Context(), v1); err == nil {
		t.Fatal("older binary migrated a newer schema")
	}
	bad := []Migration{{Version: 2}}
	if err := db.Migrate(t.Context(), bad); err == nil {
		t.Fatal("out-of-order migrations accepted")
	}
	failing := append(v2, Migration{Version: 3, Statements: []string{`CREATE TABLE c (x BIGINT)`, `NOT SQL`}})
	if err := db.Migrate(t.Context(), failing); err == nil {
		t.Fatal("broken migration applied")
	}
	if v, _ := db.Version(t.Context()); v != 2 {
		t.Fatalf("failed migration left version %d", v)
	}
	if _, err := db.Exec(`SELECT * FROM c`); err == nil {
		t.Fatal("failed migration left a table behind")
	}
}
