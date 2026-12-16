package redisstore

import (
	"context"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestRedisPendingRelay(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	defer client.Close()
	relay := Pending{Client: client, Prefix: "test:"}
	ctx, cancel := context.WithCancel(t.Context())
	got := make(chan controlplane.PendingKind, 8)
	done := make(chan error, 1)
	go func() { done <- relay.Watch(ctx, func(k controlplane.PendingKind) { got <- k }) }()
	// A fresh subscription reports every kind: anything before it was missed.
	for _, want := range controlplane.PendingKinds {
		select {
		case k := <-got:
			if k != want {
				t.Fatalf("replay got %q, want %q", k, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no replay on subscribe")
		}
	}
	// Unknown payloads on the channel are ignored.
	client.Publish(t.Context(), "test:pending", "secrets")
	deadline := time.Now().Add(2 * time.Second)
	for received := false; !received; {
		// Announce until the subscription is live.
		if err := relay.Announce(t.Context(), controlplane.PendingGrants); err != nil {
			t.Fatal(err)
		}
		select {
		case k := <-got:
			if k != controlplane.PendingGrants {
				t.Fatalf("got %q", k)
			}
			received = true
		case <-time.After(20 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatal("signal never arrived")
			}
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
