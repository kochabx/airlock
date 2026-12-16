package planstore

import (
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/storage/seal"
	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/sqldb/sqldbtest"
)

func sealedStore(t *testing.T, driver, dsn, key string, require bool) *SQL {
	t.Helper()
	s, err := openTestSQL(t, driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	var sealer *seal.Sealer
	if key != "" {
		if sealer, err = seal.ParseEncryptionKey(key); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Encrypt(sealer, require); err != nil {
		t.Fatal(err)
	}
	return s
}

func rawDocument(t *testing.T, db *sqldb.DB, id string) string {
	t.Helper()
	var doc string
	if err := db.QueryRow(db.Rebind(`SELECT document FROM airlock_plans WHERE id = $1`), id).Scan(&doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func setDocument(t *testing.T, s *SQL, id, doc string) {
	t.Helper()
	if _, err := s.db.Exec(s.db.Rebind(`UPDATE airlock_plans SET document = $1 WHERE id = $2`), doc, id); err != nil {
		t.Fatal(err)
	}
}

var (
	keyA = strings.Repeat("11", 32)
	keyB = strings.Repeat("22", 32)
)

// testEncryptedDocuments covers the at-rest guarantees on one database.
func testEncryptedDocuments(t *testing.T, driver, dsn string) {
	s := sealedStore(t, driver, dsn, keyA, true)
	secret := "password=hunter2-" + time.Now().Format(time.RFC3339Nano)
	a, err := s.Create(t.Context(), plans.Plan{Owner: "agent", Tool: "db.migrate", Args: map[string]any{"sql": secret}, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Create(t.Context(), plans.Plan{Owner: "agent", Tool: "db.migrate", Args: map[string]any{"sql": "other"}, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	docA := rawDocument(t, s.db, a.ID)
	if !seal.IsSealed(docA) || strings.Contains(docA, "hunter2") || strings.Contains(docA, "db.migrate") || strings.Contains(docA, "agent") {
		t.Fatalf("document not encrypted at rest: %.80s", docA)
	}
	if got, err := s.Get(t.Context(), a.ID); err != nil || got.Args["sql"] != secret {
		t.Fatalf("round trip: %v %v", got.Args, err)
	}
	// Two records never share a salt or ciphertext.
	if again, _ := s.sealer.Seal(a.ID, []byte("x")); again == docA {
		t.Fatal("salt reused")
	}

	// Tampering with one byte fails the GCM tag.
	tampered := []byte(docA)
	tampered[len(tampered)-5] ^= 'A' ^ 'B'
	setDocument(t, s, a.ID, string(tampered))
	if _, err := s.Get(t.Context(), a.ID); err == nil {
		t.Fatal("tampered document opened")
	}
	// Moving plan B's document onto plan A fails the plan-ID binding (AAD).
	setDocument(t, s, a.ID, rawDocument(t, s.db, b.ID))
	if _, err := s.Get(t.Context(), a.ID); err == nil {
		t.Fatal("document moved to another plan opened")
	}
	setDocument(t, s, a.ID, docA)
	if _, err := s.Get(t.Context(), a.ID); err != nil {
		t.Fatal(err)
	}
	// Another key cannot open it.
	wrong := sealedStore(t, driver, dsn, keyB, false)
	if _, err := wrong.Get(t.Context(), a.ID); err == nil {
		t.Fatal("wrong key opened the document")
	}
	if _, err := wrong.List(t.Context(), plans.Filter{}); err == nil {
		t.Fatal("wrong key listed documents")
	}
	// Without a key an encrypted document is unreadable, never misparsed.
	if _, err := sealedStore(t, driver, dsn, "", false).Get(t.Context(), a.ID); err == nil {
		t.Fatal("encrypted document read without a key")
	}
}

func TestEncryptedDocumentsSQLite(t *testing.T) {
	testEncryptedDocuments(t, "sqlite", filepath.Join(t.TempDir(), "plans.db"))
}

// TestEncryptedDocumentsPostgres runs against AIRLOCK_TEST_POSTGRES_DSN.
func TestEncryptedDocumentsPostgres(t *testing.T) {
	dsn := sqldbtest.PostgresDSN(t)
	if dsn == "" {
		t.Skip("set " + sqldbtest.PostgresDSNEnv + " (or run `make test-pg`) to run against PostgreSQL")
	}
	testEncryptedDocuments(t, "pgx", dsn)
}

func TestPlaintextDocumentsAndRequireEncryption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plans.db")
	plain := sealedStore(t, "sqlite", path, "", false)
	old, err := plain.Create(t.Context(), plans.Plan{Owner: "agent", Args: map[string]any{"replicas": 3}, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if doc := rawDocument(t, plain.db, old.ID); !strings.HasPrefix(doc, "{") {
		t.Fatalf("development store should keep JSON: %.40s", doc)
	}
	// A configured key requires sealed documents regardless of requireEncryption.
	keyed := sealedStore(t, "sqlite", path, keyA, false)
	if _, err := keyed.Get(t.Context(), old.ID); err == nil {
		t.Fatal("plaintext document accepted with an encryption key")
	}
	if _, err := keyed.Approve(t.Context(), old.ID, plans.Reviewer{Subject: "r", SystemRoles: []string{iam.RoleApprover}}); err == nil {
		t.Fatal("plan without NeedsApproval was approved")
	}
	fresh, _ := keyed.Create(t.Context(), plans.Plan{Owner: "agent", Expires: time.Now().Add(time.Hour)})
	if doc := rawDocument(t, keyed.db, fresh.ID); !seal.IsSealed(doc) {
		t.Fatal("new document not encrypted once a key is set")
	}
	// requireEncryption refuses plaintext documents and a missing key.
	strict := sealedStore(t, "sqlite", path, keyA, true)
	if _, err := strict.Get(t.Context(), old.ID); err == nil {
		t.Fatal("plaintext document accepted under requireEncryption")
	}
	s, err := openTestSQL(t, "sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Encrypt(nil, true); err == nil {
		t.Fatal("requireEncryption without a key accepted")
	}
	for _, bad := range []string{"short", strings.Repeat("zz", 32), strings.Repeat("11", 31)} {
		if _, err := seal.ParseEncryptionKey(bad); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
}
