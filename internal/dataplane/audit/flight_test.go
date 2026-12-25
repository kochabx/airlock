package audit

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

func TestFlightRecorderSnapshots(t *testing.T) {
	dir := t.TempDir()
	f, err := StartFlightRecorder(dir, 20*time.Millisecond, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Skipf("flight recorder unavailable: %v", err)
	}
	defer f.Stop()
	fast := broker.NewPipeline(func(context.Context, *broker.Call) (*broker.Result, error) { return &broker.Result{}, nil }, f.Middleware())
	if _, err := fast.Execute(t.Context(), &broker.Call{TraceID: "fast"}); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("fast successful call produced a snapshot")
	}
	failing := broker.NewPipeline(func(context.Context, *broker.Call) (*broker.Result, error) { return nil, errors.New("boom") }, f.Middleware())
	_, _ = failing.Execute(t.Context(), &broker.Call{TraceID: "t1"})
	f.writing.Wait() // snapshots are written off the request path
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("abnormal call produced %d snapshots", len(entries))
	}
	if info, _ := entries[0].Info(); info.Size() == 0 {
		t.Fatal("empty snapshot")
	}
	_, _ = failing.Execute(t.Context(), &broker.Call{TraceID: "t2"})
	f.writing.Wait()
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatal("cooldown not applied")
	}
}

func TestFlightSnapshotRetention(t *testing.T) {
	dir := t.TempDir()
	names := []string{
		"airlock-20260101T000000Z-first.trace",
		"airlock-20260101T000001Z-second.trace",
		"airlock-20260101T000002Z-third.trace",
	}
	for _, name := range append(names, "unrelated.trace") {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := pruneFlightSnapshots(dir, 2, 4); err != nil {
		t.Fatal(err)
	}
	for _, name := range names[:2] {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("old snapshot %s: %v", name, err)
		}
	}
	for _, name := range []string{names[2], "unrelated.trace"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}
