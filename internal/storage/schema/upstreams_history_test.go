package schema

import (
	"slices"
	"testing"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func TestUpstreamHistoryPruneMigration(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx, migrations[:5]); err != nil {
		t.Fatal(err)
	}

	for v := int64(1); v <= 5; v++ {
		if _, err := db.ExecContext(ctx,
			`INSERT INTO airlock_upstream_history (name, version, image_digest, upstream_json, rules_json, updated_by, updated_unix)
			 VALUES (?, ?, '', '{}', '[]', 'admin', ?)`,
			"pgsql", v, v); err != nil {
			t.Fatal(err)
		}
	}
	for v := int64(1); v <= 2; v++ {
		if _, err := db.ExecContext(ctx,
			`INSERT INTO airlock_upstream_history (name, version, image_digest, upstream_json, rules_json, updated_by, updated_unix)
			 VALUES (?, ?, '', '{}', '[]', 'admin', ?)`,
			"other", v, v); err != nil {
			t.Fatal(err)
		}
	}

	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}

	readVersions := func(name string) []int64 {
		rows, err := db.QueryContext(ctx,
			`SELECT version FROM airlock_upstream_history WHERE name = ? ORDER BY version DESC`, name)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []int64
		for rows.Next() {
			var v int64
			if err := rows.Scan(&v); err != nil {
				t.Fatal(err)
			}
			got = append(got, v)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return got
	}

	if got := readVersions("pgsql"); !slices.Equal(got, []int64{5, 4, 3}) {
		t.Fatalf("pgsql versions = %v, want [5 4 3]", got)
	}
	if got := readVersions("other"); !slices.Equal(got, []int64{2, 1}) {
		t.Fatalf("other versions = %v, want [2 1]", got)
	}
}
