package approval

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// PostgresDSNEnv names a PostgreSQL DSN for the integration tests, such as
// postgres://airlock:airlock@127.0.0.1:5432/airlock?sslmode=disable
// (`make test-pg` starts a throwaway server). Without it they skip.
const PostgresDSNEnv = "AIRLOCK_TEST_POSTGRES_DSN"

// postgresDSN returns a DSN bound to a fresh schema that is dropped after
// the test, so runs never see each other's tables; "" when unset.
func postgresDSN(t *testing.T) string {
	t.Helper()
	base := os.Getenv(PostgresDSNEnv)
	if base == "" {
		return ""
	}
	db, err := sql.Open(DriverPostgres, base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	suffix := make([]byte, 6)
	_, _ = rand.Read(suffix)
	schema := "airlock_test_" + hex.EncodeToString(suffix)
	if _, err := db.ExecContext(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("postgres: %v", err)
	}
	t.Cleanup(func() { _, _ = db.Exec("DROP SCHEMA " + schema + " CASCADE") })
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + "search_path=" + schema
}

// postgresPair opens two connections to one schema, standing in for two
// gateway replicas, or returns false when no DSN is configured.
func postgresPair(t *testing.T) ([2]*SQL, bool) {
	dsn := postgresDSN(t)
	if dsn == "" {
		return [2]*SQL{}, false
	}
	var pair [2]*SQL
	for i := range pair {
		s, err := OpenSQL(t.Context(), DriverPostgres, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		pair[i] = s
	}
	return pair, true
}
