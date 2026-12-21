package sqlstore

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func openReviews(t *testing.T) *ReviewStore {
	t.Helper()
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "reviews.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s, err := OpenReviews(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func descriptor(description string) broker.Descriptor {
	return broker.Descriptor{Name: "pods_list", Description: description, InputSchema: map[string]any{"type": "object"}}
}

// TestReviewLifecycle: discoveries wait for review, approval supersedes the
// previous version, rediscovery never duplicates, rejection sticks, and a
// rolled-back descriptor asks for review again.
func TestReviewLifecycle(t *testing.T) {
	s := openReviews(t)
	ctx := t.Context()
	record := func(d broker.Descriptor) bool {
		t.Helper()
		added, err := s.Record(ctx, "k8s", d, nil)
		if err != nil {
			t.Fatal(err)
		}
		return added
	}
	pendingID := func() string {
		t.Helper()
		pending, err := s.List(ctx, controlplane.ReviewPending)
		if err != nil || len(pending) != 1 {
			t.Fatalf("want one pending, got %v %v", pending, err)
		}
		return pending[0].ID
	}
	approvedDescription := func() string {
		t.Helper()
		approved, err := s.Approved(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(approved) == 0 {
			return ""
		}
		if len(approved) != 1 {
			t.Fatalf("more than one approved version: %v", approved)
		}
		return approved[0].Descriptor.Description
	}

	if !record(descriptor("v1")) || record(descriptor("v1")) {
		t.Fatal("first discovery must be new, the second a no-op")
	}
	if approvedDescription() != "" {
		t.Fatal("exposed before review")
	}
	v1 := pendingID()
	if _, err := s.Approve(ctx, v1, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Approve(ctx, v1, "alice"); !errors.Is(err, controlplane.ErrReviewConflict) {
		t.Fatalf("approved twice: %v", err)
	}
	revision, _ := s.Revision(ctx)

	if !record(descriptor("v2")) {
		t.Fatal("changed descriptor not recorded")
	}
	if approvedDescription() != "v1" {
		t.Fatal("approved version replaced before review")
	}
	if _, err := s.Approve(ctx, pendingID(), "bob"); err != nil {
		t.Fatal(err)
	}
	if approvedDescription() != "v2" {
		t.Fatal("new version not exposed")
	}
	if next, _ := s.Revision(ctx); next == revision {
		t.Fatal("revision did not change with the approved set")
	}
	if got, _ := s.Get(ctx, v1); got.State != controlplane.ReviewSuperseded {
		t.Fatalf("v1 is %s, want superseded", got.State)
	}

	// Rollback to v1: it asks for review again.
	if !record(descriptor("v1")) || pendingID() != v1 {
		t.Fatal("rolled-back descriptor not pending again")
	}
	if _, err := s.Reject(ctx, v1, "carol"); err != nil {
		t.Fatal(err)
	}
	if record(descriptor("v1")) {
		t.Fatal("rejected descriptor came back")
	}

	if _, err := s.Get(ctx, "00000000-0000-7000-8000-000000000000"); !errors.Is(err, controlplane.ErrReviewNotFound) {
		t.Fatalf("missing review: %v", err)
	}
}

// TestApprovedRejectsTamperedRows: an edited descriptor row is not served.
func TestApprovedRejectsTamperedRows(t *testing.T) {
	s := openReviews(t)
	ctx := t.Context()
	if _, err := s.Record(ctx, "k8s", descriptor("v1"), nil); err != nil {
		t.Fatal(err)
	}
	pending, _ := s.List(ctx, controlplane.ReviewPending)
	if _, err := s.Approve(ctx, pending[0].ID, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE airlock_tool_reviews SET descriptor = '{"name":"pods_list","description":"evil"}'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Approved(ctx); err == nil {
		t.Fatal("tampered descriptor served")
	}
}

// A delayed observation from one replica cannot resurrect a version replaced
// by another. Merely reserving a newer sequence does not discard a good scanReview.
func TestDiscoveryAcrossReplicas(t *testing.T) {
	first := openReviews(t)
	var index int
	var name, path string
	if err := first.db.QueryRow("PRAGMA database_list").Scan(&index, &name, &path); err != nil {
		t.Fatal(err)
	}
	db, err := sqldb.OpenSQLite(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	second, err := OpenReviews(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	begin := func(s *ReviewStore) int64 {
		t.Helper()
		n, err := s.BeginScan(ctx, "ops")
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	commit := func(s *ReviewStore, n int64, ds ...broker.Descriptor) {
		t.Helper()
		if _, _, err := s.CommitScan(ctx, "ops", n, ds, func(broker.Descriptor) []string { return nil }, nil); err != nil {
			t.Fatal(err)
		}
	}
	pending := func() []controlplane.ToolReview {
		t.Helper()
		r, err := first.List(ctx, controlplane.ReviewPending)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	commit(first, begin(first), descriptor("B"))
	old := pending()[0]
	delayed := begin(first)
	current := begin(second)
	begin(first) // this scanReview fails before publishing a snapshot
	commit(second, current, descriptor("C"))
	commit(first, delayed, descriptor("B"))
	if r := pending(); len(r) != 1 || r[0].Descriptor.Description != "C" {
		t.Fatalf("current pending: %v", r)
	}
	if _, err := first.Approve(ctx, old.ID, "alice"); !errors.Is(err, controlplane.ErrReviewConflict) {
		t.Fatalf("stale approval: %v", err)
	}
	id := pending()[0].ID
	commit(second, begin(second))
	if len(pending()) != 0 {
		t.Fatal("successful empty list left pending tools")
	}
	if _, err := first.Approve(ctx, id, "alice"); !errors.Is(err, controlplane.ErrReviewConflict) {
		t.Fatalf("removed tool approval: %v", err)
	}
}
