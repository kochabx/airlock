package connector

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"airlock/internal/broker"
)

func readCall(subject, tool string, access broker.AccessLevel, args map[string]any) *broker.Call {
	return &broker.Call{Kind: broker.KindTool, Principal: broker.Principal{Subject: subject}, Binding: broker.BindingMeta{Name: tool, Access: access, SecretRef: "env:mcp-token"}, Args: args}
}

// TestReadCacheCoalescesInFlightReads: identical concurrent reads make one
// downstream request; each caller gets its own copy of the result.
func TestReadCacheCoalescesInFlightReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		cache := &ReadCache{}
		h := cache.Middleware()(func(context.Context, *broker.Call) (*broker.Result, error) {
			calls.Add(1)
			<-release
			return &broker.Result{Content: []string{"pod-a log"}, Outcome: "success"}, nil
		})
		var group sync.WaitGroup
		results := make([]*broker.Result, 5)
		for i := range results {
			group.Go(func() {
				r, err := h(t.Context(), readCall("bot", "k8s.pods_log", broker.AccessRead, map[string]any{"name": "a", "tail": 100}))
				if err != nil {
					t.Error(err)
				}
				results[i] = r
			})
		}
		synctest.Wait()
		close(release)
		group.Wait()
		if calls.Load() != 1 {
			t.Fatalf("downstream calls: %d", calls.Load())
		}
		results[0].Content[0] = "changed"
		if results[1].Content[0] != "pod-a log" {
			t.Fatal("callers share one result")
		}
		// Nothing is kept without cacheSeconds.
		_, _ = h(t.Context(), readCall("bot", "k8s.pods_log", broker.AccessRead, map[string]any{"name": "a", "tail": 100}))
		if calls.Load() != 2 {
			t.Fatalf("result cached without cacheSeconds: %d", calls.Load())
		}
	})
}

// TestReadCacheTTLAndKeys: with cacheSeconds the result is reused until it
// expires, but never across callers, arguments, writes or failures.
func TestReadCacheTTLAndKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		fail := false
		cache := &ReadCache{TTL: func(string) int { return 10 }}
		h := cache.Middleware()(func(context.Context, *broker.Call) (*broker.Result, error) {
			calls.Add(1)
			if fail {
				return nil, errors.New("backend down")
			}
			return &broker.Result{Content: []string{"ok"}}, nil
		})
		run := func(c *broker.Call) {
			t.Helper()
			_, _ = h(t.Context(), c)
		}
		args := map[string]any{"namespace": "orders"}
		run(readCall("bot", "k8s.pods_list", broker.AccessRead, args))
		run(readCall("bot", "k8s.pods_list", broker.AccessRead, map[string]any{"namespace": "orders"}))
		if calls.Load() != 1 {
			t.Fatalf("cache miss on identical read: %d", calls.Load())
		}
		run(readCall("alice", "k8s.pods_list", broker.AccessRead, args))
		run(readCall("bot", "k8s.pods_list", broker.AccessRead, map[string]any{"namespace": "payments"}))
		run(readCall("bot", "k8s.scale", broker.AccessWrite, args))
		run(readCall("bot", "k8s.scale", broker.AccessWrite, args))
		if calls.Load() != 5 {
			t.Fatalf("cache crossed callers, arguments or writes: %d", calls.Load())
		}
		time.Sleep(11 * time.Second)
		run(readCall("bot", "k8s.pods_list", broker.AccessRead, args))
		if calls.Load() != 6 {
			t.Fatalf("expired entry reused: %d", calls.Load())
		}
		fail = true
		run(readCall("bot", "k8s.events_list", broker.AccessRead, args))
		fail = false
		run(readCall("bot", "k8s.events_list", broker.AccessRead, args))
		if calls.Load() != 8 {
			t.Fatalf("failure cached: %d", calls.Load())
		}
	})
}
