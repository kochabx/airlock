package sqlstore

import (
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
)

// TestOnChangeFollowsPendingList: the hook fires after commits that can
// change the pending list (current, still-pending descriptors) and stays
// quiet for rescans that change nothing and for refused decisions.
func TestOnChangeFollowsPendingList(t *testing.T) {
	s := openReviews(t)
	ctx := t.Context()
	calls := 0
	s.OnChange = func() { calls++ }
	scanReview := func(ds ...broker.Descriptor) {
		t.Helper()
		n, err := s.BeginScan(ctx, "k8s")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.CommitScan(ctx, "k8s", n, ds, func(broker.Descriptor) []string { return nil }, nil); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(step string, want int) {
		t.Helper()
		if calls != want {
			t.Fatalf("%s: %d change signals, want %d", step, calls, want)
		}
	}

	scanReview(descriptor("v1"))
	expect("new discovery", 1)
	scanReview(descriptor("v1"))
	expect("unchanged rescan", 1)
	scanReview()
	expect("tool gone from the snapshot", 2)
	scanReview(descriptor("v1"))
	expect("tool back, still pending", 3)

	pending, err := s.List(ctx, controlplane.ReviewPending)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending %v %v", pending, err)
	}
	if _, err := s.Approve(ctx, pending[0].ID, "alice"); err != nil {
		t.Fatal(err)
	}
	expect("approval", 4)
	if _, err := s.Approve(ctx, pending[0].ID, "alice"); err == nil {
		t.Fatal("approved twice")
	}
	expect("refused approval", 4)
	if n, err := s.Delete(ctx, []string{"missing"}); err != nil || n != 0 {
		t.Fatalf("delete missing: %d %v", n, err)
	}
	expect("delete of nothing", 4)
	if _, err := s.Delete(ctx, []string{pending[0].ID}); err != nil {
		t.Fatal(err)
	}
	expect("delete", 5)
}
