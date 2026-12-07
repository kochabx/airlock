package redisstore

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/kochabx/airlock/internal/broker"
)

func newMini(t *testing.T) (*miniredis.Miniredis, *redis.Client) {
	t.Helper()
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return server, client
}

// Rate-limit windows are fixed, not renewed by steady traffic.
func TestCounterIncrWindowIsFixed(t *testing.T) {
	server, client := newMini(t)
	c := Counter{Client: client, Prefix: "t:"}
	for range 3 {
		if _, err := broker.IncrWindow(t.Context(), c, "k", time.Second); err != nil {
			t.Fatal(err)
		}
		server.FastForward(400 * time.Millisecond)
	}
	// 1.2s after the window opened it has expired despite the hits.
	if n, _ := c.IncrWindow(t.Context(), "k", time.Second); n != 1 {
		t.Fatalf("window renewed by traffic: count %d", n)
	}
	if n, err := c.Incr(t.Context(), "z", 0); err != nil || n != 1 {
		t.Fatalf("zero ttl: %d %v", n, err)
	}
}

// P1-04: salt keys do not expose the session ID.
func TestSaltKeyHashed(t *testing.T) {
	server, client := newMini(t)
	s := Salts{Client: client, Prefix: "t:"}
	if _, err := s.Salt(t.Context(), "secret-session"); err != nil {
		t.Fatal(err)
	}
	for _, k := range server.Keys() {
		if strings.Contains(k, "secret-session") {
			t.Fatalf("session ID in key %q", k)
		}
	}
}

// P1-04: a (re)subscription replays stored marks.
func TestDriftWatchReplaysStoredMarks(t *testing.T) {
	_, client := newMini(t)
	d := Drift{Client: client, Prefix: "t:"}
	mark := broker.DriftMark{Upstream: "k8s", Tool: "x", Expected: "a", Actual: "b"}
	if err := d.Report(t.Context(), mark); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	got := make(chan broker.DriftMark, 4)
	go func() { _ = d.Watch(ctx, func(m broker.DriftMark) { got <- m }) }()
	select {
	case m := <-got:
		if m != mark {
			t.Fatalf("replayed %+v", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stored mark not replayed on subscribe")
	}
}
