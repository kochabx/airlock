package sqlstore

import (
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
)

func TestOnChangeFollowsCatalogUpdates(t *testing.T) {
	s := openTestCatalog(t, false)
	ctx := t.Context()
	calls := 0
	s.SetOnChange(func() { calls++ })
	scan := func(ds ...broker.Descriptor) {
		t.Helper()
		n, err := s.BeginScan(ctx, "k8s")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := s.CommitScan(ctx, "k8s", n, ds, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(step string, want int) {
		t.Helper()
		if calls != want {
			t.Fatalf("%s: %d change signals, want %d", step, calls, want)
		}
	}

	d1 := broker.Descriptor{Name: "pods_log", Description: "v1"}
	scan(d1)
	expect("new discovery", 1)
	scan(d1)
	expect("unchanged rescan", 1)

	sha1, _ := broker.Fingerprint(d1)
	if _, err := s.ApproveTool(ctx, "k8s", "pods_log", sha1, &controlplane.ToolSpec{Access: "read"}, "alice", 1); err != nil {
		t.Fatal(err)
	}
	expect("approval", 2)

	d2 := broker.Descriptor{Name: "pods_log", Description: "v2"}
	scan(d2)
	expect("drift", 3)

	if err := s.DeleteTool(ctx, "k8s", "pods_log"); err != nil {
		t.Fatal(err)
	}
	expect("delete", 4)
}
