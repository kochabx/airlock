package approval

import (
	"log/slog"
	"testing"

	"github.com/kochabx/airlock/internal/storage/planstore"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

// openTestSQL opens a plan store on its own database handle, closed with
// the test. driver is "sqlite" or "pgx".
func openTestSQL(t *testing.T, driver, dsn string) (*planstore.SQL, error) {
	t.Helper()
	db, err := sqldb.Open(t.Context(), driver, dsn)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { db.Close() })
	return planstore.OpenSQL(t.Context(), db)
}
