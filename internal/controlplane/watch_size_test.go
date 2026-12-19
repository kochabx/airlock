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
	go p.WatchFiles(ctx, func() []string { return []string{path} }, nil, func() { _, _ = p.Sync(ctx) })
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

func TestWatchFilesUsesDetectedContent(t *testing.T) {
	for _, linked := range []bool{false, true} {
		name := "same timestamp and size"
		if linked {
			name = "ConfigMap symlink"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.yaml")
			target := path
			if linked {
				target = filepath.Join(dir, "v1", "config.yaml")
				if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("v1", filepath.Join(dir, "..data")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("..data/config.yaml", path); err != nil {
					t.Fatal(err)
				}
			}
			write := func(path, value string, stamp time.Time) {
				t.Helper()
				if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(path, stamp, stamp); err != nil {
					t.Fatal(err)
				}
			}
			stamp := time.Now().Add(-time.Hour)
			write(target, "one", stamp)
			requests := make(chan struct{}, 10)
			p := New(&Snapshot[string]{})
			p.Build = func(ctx context.Context) (*Snapshot[string], error) {
				write(target, "three", stamp)
				raw, err := ReadFile(ctx, path)
				return &Snapshot[string]{Value: string(raw)}, err
			}
			go p.WatchFiles(t.Context(), func() []string { return []string{path} }, nil, func() {
				select {
				case requests <- struct{}{}:
				default:
				}
			})
			time.Sleep(30 * time.Millisecond)
			if err := os.Chtimes(target, stamp.Add(-time.Minute), stamp.Add(-time.Minute)); err != nil {
				t.Fatal(err)
			}
			select {
			case <-requests:
				t.Fatal("touch triggered sync")
			case <-time.After(35 * time.Millisecond):
			}
			if linked {
				target = filepath.Join(dir, "v2", "config.yaml")
				if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
					t.Fatal(err)
				}
				write(target, "two", stamp.Add(-time.Minute))
				link := filepath.Join(dir, "link-new")
				if err := os.Symlink("v2", link); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(link, filepath.Join(dir, "..data")); err != nil {
					t.Fatal(err)
				}
			} else {
				write(target, "two", stamp.Add(-time.Minute))
			}
			select {
			case <-requests:
			case <-time.After(time.Second):
				t.Fatal("missed content edit")
			}
			snapshot, err := p.Sync(WithSyncSource(t.Context(), "file"))
			if err != nil || snapshot.Value != "two" {
				t.Fatalf("synced %+v, %v", snapshot, err)
			}
		})
	}
}
