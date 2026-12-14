package schema

import (
	"testing"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func TestGovernanceVersionMigration(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx, migrations[:4]); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`INSERT INTO airlock_assets (name, environment, updated_by, updated_unix) VALUES ('legacy', 'prod', 'admin', 1)`,
		`INSERT INTO airlock_llm_routes (name, route_json, updated_by, updated_unix) VALUES ('legacy', '{}', 'admin', 1)`,
		`INSERT INTO airlock_a2a_agents (name, agent_json, updated_by, updated_unix) VALUES ('legacy', '{}', 'admin', 1)`,
		`INSERT INTO airlock_composites (name, composite_json, updated_by, updated_unix) VALUES ('legacy', '{}', 'admin', 1)`,
		`INSERT INTO airlock_settings (key, value_json, version, updated_by, updated_unix) VALUES ('legacy', '{}', 2, 'admin', 1)`,
		`INSERT INTO airlock_custom_policies (name, rego, enabled, version, updated_by, updated_unix) VALUES ('legacy', '', 1, 3, 'admin', 1)`,
		`UPDATE airlock_revisions SET revision = 9 WHERE name = 'governance'`,
	} {
		if _, err := db.ExecContext(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]int64{
		`SELECT version FROM airlock_assets WHERE name = 'legacy' AND environment = 'prod'`:      1,
		`SELECT version FROM airlock_llm_routes WHERE name = 'legacy' AND route_json = '{}'`:     1,
		`SELECT version FROM airlock_a2a_agents WHERE name = 'legacy' AND agent_json = '{}'`:     1,
		`SELECT version FROM airlock_composites WHERE name = 'legacy' AND composite_json = '{}'`: 1,
		`SELECT version FROM airlock_settings WHERE key = 'legacy' AND value_json = '{}'`:        2,
		`SELECT version FROM airlock_custom_policies WHERE name = 'legacy' AND enabled = 1`:      3,
	} {
		var got int64
		if err := db.QueryRowContext(ctx, query).Scan(&got); err != nil || got != want {
			t.Errorf("%s: got version %d, want %d, error %v", query, got, want, err)
		}
	}
	if rev, err := ReadRevision(ctx, db, "governance"); rev != "9" || err != nil {
		t.Fatalf("migration changed the governance revision: %s, %v", rev, err)
	}
}
