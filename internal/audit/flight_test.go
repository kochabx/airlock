package audit

import (
	"context"
	"errors"
	"log/slog"
	"os"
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
