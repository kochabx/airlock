package redisstore

import (
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// replicas returns two connections to one Redis, as two gateways would see it.
func replicas(t *testing.T) (*miniredis.Miniredis, *Conn, *Conn) {
	t.Helper()
	server := miniredis.RunT(t)
	a := Wrap(redis.NewClient(&redis.Options{Addr: server.Addr()}))
	b := Wrap(redis.NewClient(&redis.Options{Addr: server.Addr()}))
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return server, a, b
}

func TestLimiterSharesOneWindow(t *testing.T) {
	server, a, b := replicas(t)
	allowed := 0
	for i := range 10 {
		conn := a
		if i%2 == 1 {
			conn = b
		}
		ok, err := conn.Limiter().Allow(t.Context(), "alice", 4)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			allowed++
		}
	}
	// A second boundary can split the burst; never more than two windows.
	if allowed < 4 || allowed > 8 {
		t.Fatalf("allowed %d of 10 at 4/s across replicas", allowed)
	}
	for _, key := range server.Keys() {
		if !strings.HasPrefix(key, Prefix+"rl:alice:") {
			t.Fatalf("key %q escapes the namespace", key)
		}
		if server.TTL(key) <= 0 {
			t.Fatalf("window %q never expires", key)
		}
	}
}

func TestCounterAcrossReplicas(t *testing.T) {
	server, a, b := replicas(t)
	ctx := t.Context()
	if n, err := a.Counter().Incr(ctx, "calls", time.Minute); err != nil || n != 1 {
		t.Fatalf("incr: %d %v", n, err)
	}
	if n, _ := b.Counter().Incr(ctx, "calls", time.Minute); n != 2 {
		t.Fatalf("second replica saw %d", n)
	}
	if n, _ := a.Counter().Get(ctx, "calls"); n != 2 {
		t.Fatalf("get %d", n)
	}
	if n, err := a.Counter().Get(ctx, "missing"); err != nil || n != 0 {
		t.Fatalf("missing counter: %d %v", n, err)
	}
	if err := b.Counter().Reset(ctx, "calls"); err != nil {
		t.Fatal(err)
	}
	if n, _ := a.Counter().Get(ctx, "calls"); n != 0 {
		t.Fatalf("reset left %d", n)
	}
	_, _ = a.Counter().Incr(ctx, "ttl", time.Minute)
	server.FastForward(2 * time.Minute)
	if n, _ := a.Counter().Get(ctx, "ttl"); n != 0 {
		t.Fatalf("counter outlived its TTL: %d", n)
	}
}

func TestReplayClaimsOnce(t *testing.T) {
	server, a, b := replicas(t)
	ctx := t.Context()
	if ok, err := a.Replay().Claim(ctx, "otp:alice:123456", time.Minute); err != nil || !ok {
		t.Fatalf("first claim: %v %v", ok, err)
	}
	if ok, _ := b.Replay().Claim(ctx, "otp:alice:123456", time.Minute); ok {
		t.Fatal("code replayed on another replica")
	}
	server.FastForward(2 * time.Minute)
	if ok, _ := b.Replay().Claim(ctx, "otp:alice:123456", time.Minute); !ok {
		t.Fatal("expired claim still blocks")
	}
}

func TestLoopTracesAcrossReplicas(t *testing.T) {
	_, a, b := replicas(t)
	ctx := t.Context()
	check := func(c *Conn, sig string) bool {
		t.Helper()
		loop, err := c.LoopTraces().Update(ctx, "trace", sig, "check", "", 3)
		if err != nil {
			t.Fatal(err)
		}
		return loop
	}
	record := func(c *Conn, sig, outcome string) {
		t.Helper()
		if _, err := c.LoopTraces().Update(ctx, "trace", sig, "record", outcome, 3); err != nil {
			t.Fatal(err)
		}
	}
	record(a, "x", "error")
	record(b, "x", "error")
	if check(a, "x") {
		t.Fatal("two failures tripped a limit of three")
	}
	record(a, "x", "error")
	if !check(b, "x") {
		t.Fatal("three failures across replicas not detected")
	}
	record(b, "x", "success")
	if check(a, "x") {
		t.Fatal("success did not clear the trace")
	}
	// A-B-A-B oscillation is a loop too.
	for _, sig := range []string{"p", "q", "p", "q"} {
		record(a, sig, "error")
	}
	if !check(b, "p") {
		t.Fatal("oscillation not detected")
	}
}
