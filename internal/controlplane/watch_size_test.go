package controlplane

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// An edit that keeps the modification time (coarse timestamps) but changes
// the size still reloads, exactly once.
func TestWatchFilesNoticesSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	var builds atomic.Int32
	p := New(&Snapshot[int]{Value: 0})
	p.Build = func(context.Context) (*Snapshot[int], error) {
		return &Snapshot[int]{Value: int(builds.Add(1))}, nil
	}
	ctx := t.Context()
	go p.WatchFiles(ctx, func() []string { return []string{path} }, 5*time.Millisecond, func() { _, _ = p.Sync(ctx) })
	time.Sleep(20 * time.Millisecond)
	// Replace the file atomically so no tick sees the edit half done.
	next := path + ".new"
	if err := os.WriteFile(next, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(next, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, path); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for builds.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if n := builds.Load(); n != 1 {
		t.Fatalf("builds = %d, want 1", n)
	}
}
