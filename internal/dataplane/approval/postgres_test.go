package approval

import (
	"testing"

	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/sqldb/sqldbtest"
	"github.com/kochabx/airlock/internal/storage/sqlstore"
)

// postgresPair opens two connections to one schema, standing in for two
// gateway replicas, or returns false when no DSN is configured.
func postgresPair(t *testing.T) ([2]*sqlstore.PlanStore, bool) {
	dsn := sqldbtest.PostgresDSN(t)
	if dsn == "" {
		return [2]*sqlstore.PlanStore{}, false
	}
	var pair [2]*sqlstore.PlanStore
	for i := range pair {
		s, err := openTestSQL(t, sqldb.Postgres, dsn)
		if err != nil {
			t.Fatal(err)
		}
		pair[i] = s
	}
	return pair, true
}
