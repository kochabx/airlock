package cliops

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/app"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/sqlstore"
)

func openTestAppChanges(t *testing.T, dbPath string) *sqlstore.ChangeStore {
	t.Helper()
	db, err := sqldb.OpenSQLite(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return sqlstore.OpenChanges(t.Context(), db)
}

func TestChangeSignEd25519AndHMAC(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "sign.db")
	store := openTestAppChanges(t, dbPath)

	// 1. Ed25519 keygen + SignChange + buildChangeGuard verification.
	pub, privPEM, err := GenerateSignKeypair()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "sign.pem")
	if err := os.WriteFile(keyPath, privPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgEd := controlplane.Config{
		Storage:       controlplane.Storage{Path: dbPath},
		SignPublicKey: pub,
	}
	guardEd, err := app.BuildChangeGuard(cfgEd, store)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"username":"alice","kind":"user"}`)
	ch, err := guardEd.Authorize(ctx, "iam", "user.create", "alice", "root", body, "create user alice", "")
	if !errors.Is(err, brokercp.ErrSignatureRequired) {
		t.Fatalf("expected ErrSignatureRequired, got %v", err)
	}
	_, token, err := SignChange(ctx, cfgEd, ch.ChangeID, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guardEd.Authorize(ctx, "iam", "user.create", "alice", "root", body, "create user alice", token); err != nil {
		t.Fatalf("Ed25519 Authorize failed: %v", err)
	}

	// 2. HMAC via SecretKey + SignChange + buildChangeGuard verification.
	t.Setenv("TEST_SIGN_SECRET", "super-secret-key-for-hmac-signing")
	cfgHMAC := controlplane.Config{
		Storage:   controlplane.Storage{Path: dbPath},
		SecretKey: controlplane.SecretFromEnv("TEST_SIGN_SECRET"),
	}
	guardHMAC, err := app.BuildChangeGuard(cfgHMAC, store)
	if err != nil {
		t.Fatal(err)
	}
	ch2, err := guardHMAC.Authorize(ctx, "catalog", "tool.approve", "k8s/pods_log", "root", nil, "approve k8s.pods_log", "")
	if !errors.Is(err, brokercp.ErrSignatureRequired) {
		t.Fatalf("expected ErrSignatureRequired, got %v", err)
	}
	_, token2, err := SignChange(ctx, cfgHMAC, ch2.ChangeID, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guardHMAC.Authorize(ctx, "catalog", "tool.approve", "k8s/pods_log", "root", nil, "approve k8s.pods_log", token2); err != nil {
		t.Fatalf("HMAC Authorize failed: %v", err)
	}

	// 3. Fail-closed when neither key is configured.
	guardNone, err := app.BuildChangeGuard(controlplane.Config{}, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guardNone.Authorize(ctx, "iam", "user.create", "bob", "root", body, "create bob", ""); !errors.Is(err, brokercp.ErrSignatureUnavailable) {
		t.Fatalf("expected ErrSignatureUnavailable, got %v", err)
	}
	_ = time.Second
}
