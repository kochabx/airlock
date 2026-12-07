package storage

import (
	"context"
	"testing"
	"time"

	"airlock/internal/connector"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestRedisDriftBroadcast(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	defer client.Close()
	store := RedisDrift{Client: client, Prefix: "test:"}
	ctx, cancel := context.WithCancel(t.Context())
	got := make(chan connector.DriftMark, 1)
	done := make(chan error, 1)
	go func() {
		done <- store.Watch(ctx, func(m connector.DriftMark) {
			select {
			case got <- m:
			default:
			}
		})
	}()
	mark := connector.DriftMark{Upstream: "k8s", Tool: "pods_get", Expected: "v1", Actual: "evil"}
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
