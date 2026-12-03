package connector

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestAdoptDriftPausesOrClearsStaleMarks(t *testing.T) {
	store := &MemoryDrift{}
	_ = store.Report(t.Context(), DriftMark{Upstream: "k8s", Tool: "pods_get", Expected: "v1", Actual: "evil"})
	source := NewMCP(Upstream{})
	source.Name, source.Drift, source.SchemaPins = "k8s", store, map[string]string{"pods_get": "v1"}
	if err := source.AdoptDrift(t.Context()); err != nil || !source.Paused() {
		t.Fatalf("mark against the current pin did not pause: %v", err)
	}
	// The lock moved on (reviewed new descriptor): the old mark is stale.
	source.SetPins(map[string]string{"pods_get": "v2"})
	if err := source.AdoptDrift(t.Context()); err != nil || source.Paused() {
		t.Fatalf("stale mark kept the server paused: %v", err)
	}
	if marks, _ := store.Marks(t.Context(), "k8s"); len(marks) != 0 {
		t.Fatalf("stale marks not cleared: %v", marks)
	}
}

func TestRedisDriftBroadcast(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	defer client.Close()
	store := RedisDrift{Client: client, Prefix: "test:"}
	ctx, cancel := context.WithCancel(t.Context())
	got := make(chan DriftMark, 1)
	done := make(chan error, 1)
	go func() {
		done <- store.Watch(ctx, func(m DriftMark) {
			select {
			case got <- m:
			default:
			}
		})
	}()
	mark := DriftMark{Upstream: "k8s", Tool: "pods_get", Expected: "v1", Actual: "evil"}
	deadline := time.Now().Add(2 * time.Second)
	for {
		// Publish until the subscription is live.
		if err := store.Report(t.Context(), mark); err != nil {
			t.Fatal(err)
		}
		select {
		case m := <-got:
			if m != mark {
				t.Fatalf("wrong mark %+v", m)
			}
			marks, err := store.Marks(t.Context(), "k8s")
			if err != nil || len(marks) != 1 {
				t.Fatalf("mark not stored: %v %v", marks, err)
			}
			if err := store.Clear(t.Context(), "k8s"); err != nil {
				t.Fatal(err)
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			return
		case <-time.After(50 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatal("watcher never received the mark")
			}
		}
	}
}
