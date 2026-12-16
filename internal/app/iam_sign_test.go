package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/storage/accounts"
	"github.com/kochabx/airlock/internal/storage/seal"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func openTestAppAccounts(t *testing.T, dbPath string) *accounts.Store {
	t.Helper()
	db, err := sqldb.OpenSQLite(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	sealer, err := seal.ParseEncryptionKey("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	store, err := accounts.Open(t.Context(), db, sealer)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestIAMSignEd25519AndHMAC(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "iam.db")
	store := openTestAppAccounts(t, dbPath)

	// 1. Ed25519 keygen + SignIAMChange + buildIAMGuard verification.
	pub, privPEM, err := GenerateIAMSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "iam-sign.pem")
	if err := os.WriteFile(keyPath, privPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgEd := controlplane.Config{
		Storage:          controlplane.Storage{Path: dbPath},
		IAMSignPublicKey: pub,
	}
	guardEd, err := buildIAMGuard(cfgEd, store)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"username":"alice","kind":"user"}`)
	ch, err := guardEd.Authorize(ctx, "user.create", "alice", "root", body, "create user alice", "")
	if !errors.Is(err, iam.ErrSignatureRequired) {
		t.Fatalf("expected ErrSignatureRequired, got %v", err)
	}
	_, token, err := SignIAMChange(ctx, cfgEd, ch.ChangeID, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guardEd.Authorize(ctx, "user.create", "alice", "root", body, "create user alice", token); err != nil {
		t.Fatalf("Ed25519 Authorize failed: %v", err)
	}

	// 2. HMAC via SecretKey + SignIAMChange + buildIAMGuard verification.
	t.Setenv("TEST_IAM_SECRET", "super-secret-key-for-hmac-signing")
	cfgHMAC := controlplane.Config{
		Storage:   controlplane.Storage{Path: dbPath},
		SecretKey: controlplane.SecretFromEnv("TEST_IAM_SECRET"),
	}
	guardHMAC, err := buildIAMGuard(cfgHMAC, store)
	if err != nil {
		t.Fatal(err)
	}
	ch2, err := guardHMAC.Authorize(ctx, "user.delete", "alice", "root", nil, "delete alice", "")
	if !errors.Is(err, iam.ErrSignatureRequired) {
		t.Fatalf("expected ErrSignatureRequired, got %v", err)
	}
	_, token2, err := SignIAMChange(ctx, cfgHMAC, ch2.ChangeID, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guardHMAC.Authorize(ctx, "user.delete", "alice", "root", nil, "delete alice", token2); err != nil {
		t.Fatalf("HMAC Authorize failed: %v", err)
	}

	// 3. Fail-closed when neither key is configured.
	guardNone, err := buildIAMGuard(controlplane.Config{}, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guardNone.Authorize(ctx, "user.create", "bob", "root", body, "create bob", ""); !errors.Is(err, iam.ErrSignatureUnavailable) {
		t.Fatalf("expected ErrSignatureUnavailable, got %v", err)
	}
	_ = time.Second
}
