package upstreams

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/storage/seal"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func openTestStore(t *testing.T, withSealer bool) *Store {
	t.Helper()
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var sealer *seal.Sealer
	if withSealer {
		s, err := seal.ParseEncryptionKey("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
		if err != nil {
			t.Fatal(err)
		}
		if sealer, err = s.Derive("airlock:upstream-secrets:v1"); err != nil {
			t.Fatal(err)
		}
	}
	st, err := Open(t.Context(), db, sealer)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestStoreCRUDAndKVSecrets(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t, true)

	rev0, err := st.Revision(ctx)
	if err != nil || rev0 != "1" {
		t.Fatalf("initial rev = %q, %v", rev0, err)
	}

	rec := controlplane.UpstreamRecord{
		Name:     "github",
		Enabled:  true,
		Upstream: json.RawMessage(`{"transport":"stdio","container":{"image":"ghcr.io/github/mcp:v1"}}`),
		Rules:    json.RawMessage(`[{"name":"gh-read","upstream":"github","match":["*"],"access":"read"}]`),
	}
	created, err := st.Create(ctx, rec, map[string]string{"TOKEN": "ghp_123", "ORG": "acme"}, "alice", 10)
	if err != nil {
		t.Fatal(err)
	}
	if created.Version != 1 || !created.HasSecret || !slices.Equal(created.SecretKeys, []string{"ORG", "TOKEN"}) {
		t.Fatalf("unexpected created record: %+v", created)
	}
	if rev1, _ := st.Revision(ctx); rev1 != "2" {
		t.Fatalf("rev after create = %q", rev1)
	}

	// CAS conflict
	_, err = st.Update(ctx, created, 99, controlplane.SecretKeep, nil, nil, "alice")
	if !errors.Is(err, controlplane.ErrUpstreamConflict) {
		t.Fatalf("expected CAS conflict, got %v", err)
	}

	// Partial KV update: keep ORG, update TOKEN, add EXTRA, delete ORG
	updated, err := st.Update(ctx, created, 1, controlplane.SecretKeep, map[string]string{"TOKEN": "ghp_456", "EXTRA": "val"}, []string{"ORG"}, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if updated.Version != 2 || !slices.Equal(updated.SecretKeys, []string{"EXTRA", "TOKEN"}) {
		t.Fatalf("unexpected updated record: %+v", updated)
	}
	if val, err := st.ResolveSecretKey(ctx, "github", "TOKEN"); err != nil || val != "ghp_456" {
		t.Fatalf("ResolveSecretKey = %q, %v", val, err)
	}

	// Upgrade the image and record the new version.
	upgraded, err := st.UpgradeDigest(ctx, "github", "sha256:bbb", "alice")
	if err != nil || upgraded.ImageDigest != "sha256:bbb" || upgraded.Version != 3 {
		t.Fatalf("upgrade = %+v, %v", upgraded, err)
	}

	// History & Rollback
	hist, err := st.ListHistory(ctx, "github")
	if err != nil || len(hist) != 3 {
		t.Fatalf("history len = %d, err = %v", len(hist), err)
	}
	rolled, err := st.Rollback(ctx, "github", 1, "alice")
	if err != nil || rolled.Version != 4 || rolled.ImageDigest != "" {
		t.Fatalf("rollback = %+v, %v", rolled, err)
	}
	hist, err = st.ListHistory(ctx, "github")
	if err != nil || len(hist) != 3 || hist[0].Version != 4 || hist[1].Version != 3 || hist[2].Version != 2 {
		t.Fatalf("history after rollback = %+v, err = %v", hist, err)
	}
	if _, err := st.Rollback(ctx, "github", 1, "alice"); !errors.Is(err, controlplane.ErrUpstreamHistoryNotFound) {
		t.Fatalf("expected ErrUpstreamHistoryNotFound for pruned v1, got %v", err)
	}

	// Delete
	if err := st.Delete(ctx, "github"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx, "github"); !errors.Is(err, controlplane.ErrUpstreamNotFound) {
		t.Fatalf("expected not found after delete, got %v", err)
	}
}

func TestStoreHistoryRetention(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t, false)

	rec := controlplane.UpstreamRecord{
		Name:     "pgsql",
		Enabled:  true,
		Upstream: json.RawMessage(`{"transport":"stdio","container":{"image":"ghcr.io/example/pgsql:v1"}}`),
	}
	cur, err := st.Create(ctx, rec, nil, "admin", 10)
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		cur, err = st.Update(ctx, cur, cur.Version, controlplane.SecretKeep, nil, nil, "admin")
		if err != nil {
			t.Fatal(err)
		}
	}
	if cur.Version != 5 {
		t.Fatalf("expected version 5, got %d", cur.Version)
	}

	hist, err := st.ListHistory(ctx, "pgsql")
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != 3 || hist[0].Version != 5 || hist[1].Version != 4 || hist[2].Version != 3 {
		t.Fatalf("unexpected history versions: %+v", hist)
	}

	if _, err := st.Rollback(ctx, "pgsql", 2, "admin"); !errors.Is(err, controlplane.ErrUpstreamHistoryNotFound) {
		t.Fatalf("expected ErrUpstreamHistoryNotFound for pruned v2, got %v", err)
	}

	rolled, err := st.Rollback(ctx, "pgsql", 3, "admin")
	if err != nil || rolled.Version != 6 {
		t.Fatalf("rollback to v3 = %+v, %v", rolled, err)
	}
	hist, err = st.ListHistory(ctx, "pgsql")
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != 3 || hist[0].Version != 6 || hist[1].Version != 5 || hist[2].Version != 4 {
		t.Fatalf("unexpected history after rollback: %+v", hist)
	}
}

func TestStoreEncryptionRequired(t *testing.T) {
	st := openTestStore(t, false)
	rec := controlplane.UpstreamRecord{Name: "x", Enabled: true, Upstream: json.RawMessage(`{"transport":"http","endpoint":"https://x.example/mcp"}`)}
	_, err := st.Create(t.Context(), rec, map[string]string{"token": "s3cr3t"}, "alice", 10)
	if !errors.Is(err, controlplane.ErrUpstreamEncryptionRequired) {
		t.Fatalf("expected ErrUpstreamEncryptionRequired, got %v", err)
	}
}

func TestResolveDigestChecksDesiredVersionAndPreservesHistory(t *testing.T) {
	ctx := t.Context()
	st := openTestStore(t, false)
	first, err := st.Create(ctx, controlplane.UpstreamRecord{
		Name: "image", Enabled: true, Upstream: json.RawMessage(`{"container":{"image":"a:v1"}}`),
	}, nil, "admin", 0)
	if err != nil {
		t.Fatal(err)
	}
	update := first
	update.Upstream = json.RawMessage(`{"container":{"image":"a:v2"}}`)
	second, err := st.UpdateImage(ctx, update, update.Version, controlplane.SecretKeep, nil, nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ResolveDigest(ctx, first, "sha256:stale"); !errors.Is(err, controlplane.ErrUpstreamConflict) {
		t.Fatalf("stale worker: %v", err)
	}
	if err := st.ResolveDigest(ctx, second, "sha256:accepted"); err != nil {
		t.Fatal(err)
	}
	if err := st.ResolveDigest(ctx, second, "sha256:other"); !errors.Is(err, controlplane.ErrUpstreamConflict) {
		t.Fatalf("duplicate worker: %v", err)
	}
	latest, err := st.Get(ctx, second.Name)
	if err != nil || latest.ImageDigest != "sha256:accepted" || latest.Version != second.Version {
		t.Fatalf("persisted digest: %+v, %v", latest, err)
	}
	history, err := st.ListHistory(ctx, second.Name)
	if err != nil || len(history) != 2 || history[0].ImageDigest != latest.ImageDigest {
		t.Fatalf("digest history: %+v, %v", history, err)
	}
}
