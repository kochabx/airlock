package sqlstore

import (
	"testing"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

// openTestSQL opens a plan store on its own database handle, closed with
// the test. driver is "sqlite" or "pgx".
func openTestSQL(t *testing.T, driver, dsn string) (*PlanStore, error) {
	t.Helper()
	db, err := sqldb.Open(t.Context(), driver, dsn)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { db.Close() })
	return OpenPlans(t.Context(), db)
}
