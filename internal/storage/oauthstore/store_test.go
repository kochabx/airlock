package oauthstore

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/sqldb/sqldbtest"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	var db *sqldb.DB
	var err error
	if dsn := sqldbtest.PostgresDSN(t); dsn != "" {
		db, err = sqldb.Open(t.Context(), sqldb.Postgres, dsn)
	} else {
		db, err = sqldb.Open(t.Context(), sqldb.SQLite, filepath.Join(t.TempDir(), "oauth.db"))
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := Open(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestOAuthClientsLifecycleAndPruning(t *testing.T) {
	store := openTestStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)

	if _, err := store.Client(ctx, "missing"); !errors.Is(err, broker.ErrOAuthNotFound) {
		t.Fatalf("expected ErrOAuthNotFound, got %v", err)
	}

	c1 := broker.OAuthClient{
		ID:           "c1",
		Kind:         broker.OAuthClientDCR,
		Name:         "Claude Desktop",
		RedirectURIs: []string{"http://127.0.0.1:8999/cb"},
		Created:      now.Add(-2 * time.Hour),
		LastUsed:     now.Add(-2 * time.Hour),
	}
	c2 := broker.OAuthClient{
		ID:           "c2",
		Kind:         broker.OAuthClientCIMD,
		Name:         "CIMD Client",
		RedirectURIs: []string{"https://app.example/cb"},
		Created:      now.Add(-2 * time.Hour),
		LastUsed:     now.Add(-2 * time.Hour),
		Fetched:      now,
	}
	if err := store.SaveClient(ctx, c1); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveClient(ctx, c2); err != nil {
		t.Fatal(err)
	}

	got, err := store.Client(ctx, "c1")
	if err != nil || got.Name != "Claude Desktop" || len(got.RedirectURIs) != 1 {
		t.Fatalf("Client(c1) = %+v, %v", got, err)
	}
	// Metadata-document clients arrive unauthenticated too: they count.
	if count, err := store.CountClients(ctx); err != nil || count != 2 {
		t.Fatalf("CountClients = %d, %v (want DCR + CIMD)", count, err)
	}

	// Touch both so they are active, then prune idle before -1h (nothing pruned).
	if err := store.TouchClient(ctx, "c1", now); err != nil {
		t.Fatal(err)
	}
	if err := store.TouchClient(ctx, "c2", now); err != nil {
		t.Fatal(err)
	}
	pruned, err := store.PruneClients(ctx, now.Add(-time.Hour), now)
	if err != nil || pruned != 0 {
		t.Fatalf("expected 0 pruned, got %d (%v)", pruned, err)
	}

	// Prune idle before +1h -> both idle dynamic clients pruned.
	pruned, err = store.PruneClients(ctx, now.Add(time.Hour), now)
	if err != nil || pruned != 2 {
		t.Fatalf("expected 2 pruned, got %d (%v)", pruned, err)
	}
	for _, id := range []string{"c1", "c2"} {
		if _, err := store.Client(ctx, id); !errors.Is(err, broker.ErrOAuthNotFound) {
			t.Fatalf("expected %s pruned, got %v", id, err)
		}
	}
}

func TestOAuthCodesSingleUseAndExpiry(t *testing.T) {
	store := openTestStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)

	if err := store.SaveClient(ctx, broker.OAuthClient{
		ID:           "c1",
		Kind:         broker.OAuthClientDCR,
		Name:         "Cursor",
		RedirectURIs: []string{"http://127.0.0.1/cb"},
		Created:      now,
		LastUsed:     now,
	}); err != nil {
		t.Fatal(err)
	}

	code := broker.OAuthCode{
		Hash:        "hash-live",
		ClientID:    "c1",
		Subject:     "alice",
		RedirectURI: "http://127.0.0.1/cb",
		Challenge:   "s256-challenge",
		Resource:    "https://airlock.example/mcp",
		Scope:       "mcp",
		Generation:  1,
		Expires:     now.Add(5 * time.Minute),
	}
	if err := store.SaveCode(ctx, code); err != nil {
		t.Fatal(err)
	}
	got, err := store.TakeCode(ctx, "hash-live", now)
	if err != nil || got.Subject != "alice" || got.Challenge != "s256-challenge" {
		t.Fatalf("TakeCode = %+v, %v", got, err)
	}
	// Second TakeCode must fail (single-use).
	if _, err := store.TakeCode(ctx, "hash-live", now); !errors.Is(err, broker.ErrOAuthNotFound) {
		t.Fatalf("expected ErrOAuthNotFound on replay, got %v", err)
	}

	// Expired code must fail.
	expired := code
	expired.Hash = "hash-exp"
	expired.Expires = now.Add(-time.Second)
	if err := store.SaveCode(ctx, expired); err != nil {
		t.Fatal(err)
	}
	if _, err := store.TakeCode(ctx, "hash-exp", now); !errors.Is(err, broker.ErrOAuthNotFound) {
		t.Fatalf("expected ErrOAuthNotFound for expired code, got %v", err)
	}
}

func TestOAuthRefreshFamilyRotationReplayAndRevoke(t *testing.T) {
	store := openTestStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)

	if err := store.SaveClient(ctx, broker.OAuthClient{
		ID:           "c1",
		Kind:         broker.OAuthClientDCR,
		Name:         "VSCode",
		RedirectURIs: []string{"http://127.0.0.1/cb"},
		Created:      now,
		LastUsed:     now,
	}); err != nil {
		t.Fatal(err)
	}

	fam := broker.OAuthFamily{
		ID:         "fam-1",
		ClientID:   "c1",
		ClientName: "VSCode",
		Subject:    "alice",
		Resource:   "https://airlock.example/mcp",
		Scope:      "mcp",
		Generation: 1,
		Created:    now,
		LastUsed:   now,
		Expires:    now.Add(24 * time.Hour),
	}
	if err := store.StartFamily(ctx, fam, broker.OAuthRefresh{
		Hash:    "rt-1",
		Family:  "fam-1",
		Expires: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Rotate rt-1 -> rt-2.
	rotated, err := store.Rotate(ctx, "rt-1", broker.OAuthRefresh{
		Hash:    "rt-2",
		Family:  "fam-1",
		Expires: now.Add(24 * time.Hour),
	}, now.Add(time.Minute))
	if err != nil || rotated.ID != "fam-1" {
		t.Fatalf("Rotate(rt-1) = %+v, %v", rotated, err)
	}
	if byTok, err := store.FamilyOf(ctx, "rt-2"); err != nil || byTok.ID != "fam-1" {
		t.Fatalf("FamilyOf(rt-2) = %+v, %v", byTok, err)
	}

	// Replaying spent rt-1 must return ErrOAuthReplay and revoke the family.
	if _, err := store.Rotate(ctx, "rt-1", broker.OAuthRefresh{
		Hash:    "rt-3",
		Family:  "fam-1",
		Expires: now.Add(24 * time.Hour),
	}, now.Add(2*time.Minute)); !errors.Is(err, broker.ErrOAuthReplay) {
		t.Fatalf("expected ErrOAuthReplay, got %v", err)
	}
	checkFam, err := store.Family(ctx, "fam-1")
	if err != nil || checkFam.Revoked == nil {
		t.Fatalf("expected family revoked after replay, got %+v (%v)", checkFam, err)
	}
	// Active rt-2 can no longer be used either.
	if _, err := store.Rotate(ctx, "rt-2", broker.OAuthRefresh{
		Hash:    "rt-4",
		Family:  "fam-1",
		Expires: now.Add(24 * time.Hour),
	}, now.Add(3*time.Minute)); err == nil {
		t.Fatal("expected revoked family to reject rt-2")
	}

	// Start a second family and revoke it explicitly.
	fam2 := fam
	fam2.ID = "fam-2"
	if err := store.StartFamily(ctx, fam2, broker.OAuthRefresh{
		Hash:    "rt-fam2",
		Family:  "fam-2",
		Expires: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	list, err := store.Families(ctx, "alice", now)
	if err != nil || len(list) != 1 || list[0].ID != "fam-2" {
		t.Fatalf("expected 1 active family (fam-2), got %+v (%v)", list, err)
	}
	if err := store.RevokeFamily(ctx, "fam-2", "alice", now); err != nil {
		t.Fatal(err)
	}
	list, err = store.Families(ctx, "alice", now)
	if err != nil || len(list) != 0 {
		t.Fatalf("expected 0 active families after revoke, got %+v (%v)", list, err)
	}
}

// An expired refresh token is not found, never a replay: it must not
// revoke a family whose newer token is still live.
func TestOAuthRotateExpiredTokenDoesNotRevoke(t *testing.T) {
	store := openTestStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	if err := store.SaveClient(ctx, broker.OAuthClient{ID: "c1", Kind: broker.OAuthClientDCR, Name: "x",
		RedirectURIs: []string{"http://127.0.0.1/cb"}, Created: now, LastUsed: now}); err != nil {
		t.Fatal(err)
	}
	fam := broker.OAuthFamily{ID: "f", ClientID: "c1", Subject: "alice", Generation: 1,
		Created: now, LastUsed: now, Expires: now.Add(24 * time.Hour)}
	if err := store.StartFamily(ctx, fam, broker.OAuthRefresh{Hash: "old", Family: "f", Expires: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	_, err := store.Rotate(ctx, "old", broker.OAuthRefresh{Hash: "new", Family: "f", Expires: now.Add(time.Hour)}, now.Add(2*time.Minute))
	if !errors.Is(err, broker.ErrOAuthNotFound) {
		t.Fatalf("expired token: %v, want not found", err)
	}
	if f, err := store.Family(ctx, "f"); err != nil || f.Revoked != nil {
		t.Fatalf("family revoked by an expired token: %+v %v", f, err)
	}
}
