package redisstore

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/kochabx/airlock/internal/broker"
)

// TestHistorySharedAcrossReplicas: a taint recorded through one replica's
// store is seen by another, survives the window, and expires when idle.
func TestHistorySharedAcrossReplicas(t *testing.T) {
	server := miniredis.RunT(t)
	a := History{Client: redis.NewClient(&redis.Options{Addr: server.Addr()}), Prefix: "t:"}
	b := History{Client: redis.NewClient(&redis.Options{Addr: server.Addr()}), Prefix: "t:"}
	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := a.Append(t.Context(), "s1", broker.HistoryEntry{Tool: "db.read", Access: "read", Outcome: "success", Redacted: true, Time: now}, 2, time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"x", "y"} {
		if err := b.Append(t.Context(), "s1", broker.HistoryEntry{Tool: tool, Time: now}, 2, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	got, err := a.Load(t.Context(), "s1")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Redacted || got.Injection || len(got.Calls) != 2 || got.Calls[0].Tool != "x" || !got.Calls[1].Time.Equal(now) {
		t.Fatalf("shared history: %+v", got)
	}
	if empty, err := b.Load(t.Context(), "other"); err != nil || len(empty.Calls) != 0 || empty.Redacted {
		t.Fatalf("unknown session: %+v %v", empty, err)
	}
	server.FastForward(2 * time.Hour)
	if gone, _ := b.Load(t.Context(), "s1"); gone.Redacted || len(gone.Calls) != 0 {
		t.Fatalf("idle session kept: %+v", gone)
	}
}
