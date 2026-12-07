package connector

import (
	"context"
	"github.com/alicebob/miniredis/v2"
	"github.com/kochabx/airlock/internal/storage/redisstore"
	"github.com/redis/go-redis/v9"
	"testing"
)

func TestAgentLoopRepeatedAndAlternatingFailures(t *testing.T) {
	for _, shared := range []bool{false, true} {
		guard := &AgentLoop{}
		if shared {
			server := miniredis.RunT(t)
			client := redis.NewClient(&redis.Options{Addr: server.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			guard.Traces = redisstore.LoopTraces{Client: client}
		}
		ctx := context.Background()
		for _, signature := range []string{"A", "A"} {
			blocked, err := guard.update(ctx, "repeat", signature, "check", "")
			if err != nil || blocked {
				t.Fatalf("premature block %v %v", blocked, err)
			}
			_, err = guard.update(ctx, "repeat", signature, "record", "failure")
			if err != nil {
				t.Fatal(err)
			}
		}
		blocked, err := guard.update(ctx, "repeat", "A", "check", "")
		if err != nil || !blocked {
			t.Fatalf("missing repeated failure block %v %v", blocked, err)
		}
		blocked, _ = guard.update(ctx, "repeat", "B", "check", "")
		if blocked {
			t.Fatal("corrected call blocked")
		}
		for _, signature := range []string{"A", "B", "A", "B"} {
			_, err = guard.update(ctx, "alternate", signature, "record", "failure")
			if err != nil {
				t.Fatal(err)
			}
		}
		blocked, err = guard.update(ctx, "alternate", "A", "check", "")
		if err != nil || !blocked {
			t.Fatalf("missing alternating block %v %v", blocked, err)
		}
		_, _ = guard.update(ctx, "alternate", "C", "record", "success")
		blocked, _ = guard.update(ctx, "alternate", "A", "check", "")
		if blocked {
			t.Fatal("successful call did not reset history")
		}
	}
}
