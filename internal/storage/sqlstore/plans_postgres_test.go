package sqlstore

import (
	"testing"

	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/sqldb/sqldbtest"
)

// postgresPair opens two connections to one schema, standing in for two
// gateway replicas, or returns false when no DSN is configured.
func postgresPair(t *testing.T) ([2]*PlanStore, bool) {
	dsn := sqldbtest.PostgresDSN(t)
	if dsn == "" {
		return [2]*PlanStore{}, false
	}
	var pair [2]*PlanStore
	for i := range pair {
		s, err := openTestSQL(t, sqldb.Postgres, dsn)
		if err != nil {
			t.Fatal(err)
		}
		pair[i] = s
	}
	return pair, true
}
