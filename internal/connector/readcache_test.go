package connector

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kochabx/airlock/internal/broker"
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

// Cancellation belongs to a waiter, while the shared execution remains alive.
func TestReadCacheWaiterCancellationIsolation(t *testing.T) {
	for _, cancelLeader := range []bool{true, false} {
		t.Run(fmt.Sprint("leader=", cancelLeader), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls atomic.Int32
				release := make(chan struct{})
				cache := &ReadCache{}
				h := cache.Middleware()(func(ctx context.Context, _ *broker.Call) (*broker.Result, error) {
					calls.Add(1)
					select {
					case <-release:
						return &broker.Result{Content: []string{"ok"}}, nil
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				})
				first, cancelFirst := context.WithCancel(t.Context())
				defer cancelFirst()
				second, cancelSecond := context.WithCancel(t.Context())
				defer cancelSecond()
				errorsOut := []chan error{make(chan error, 1), make(chan error, 1)}
				for i, ctx := range []context.Context{first, second} {
					go func() {
						result, err := h(ctx, readCall("bot", "read", broker.AccessRead, nil))
						if err == nil && (result == nil || result.Content[0] != "ok") {
							err = errors.New("incorrect shared result")
						}
						errorsOut[i] <- err
					}()
					synctest.Wait()
				}
				canceled, surviving := 1, 0
				if cancelLeader {
					canceled, surviving = 0, 1
					cancelFirst()
				} else {
					cancelSecond()
				}
				if err := <-errorsOut[canceled]; !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled waiter: %v", err)
				}
				close(release)
				if err := <-errorsOut[surviving]; err != nil {
					t.Fatalf("surviving waiter: %v", err)
				}
				if calls.Load() != 1 {
					t.Fatalf("downstream calls = %d", calls.Load())
				}
			})
		})
	}
}

// TestReadCacheKeepsDownstreamTime: the leader's downstream time reaches
// every caller that shared the request, errors included; a cache hit made
// no downstream request and reports none.
func TestReadCacheKeepsDownstreamTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		fail := false
		cache := &ReadCache{TTL: func(string) int { return 60 }}
		h := cache.Middleware()(func(_ context.Context, call *broker.Call) (*broker.Result, error) {
			<-release
			call.DownstreamMS = 42
			if fail {
				return nil, errors.New("downstream failed")
			}
			return &broker.Result{Outcome: "success"}, nil
		})
		args := map[string]any{"name": "a"}
		calls := make([]*broker.Call, 3)
		var group sync.WaitGroup
		for i := range calls {
			calls[i] = readCall("bot", "k8s.pods_log", broker.AccessRead, args)
			group.Go(func() {
				if _, err := h(t.Context(), calls[i]); err != nil {
					t.Error(err)
				}
			})
		}
		synctest.Wait()
		close(release)
		group.Wait()
		for i, call := range calls {
			if call.DownstreamMS != 42 {
				t.Fatalf("caller %d downstream time %d, want 42", i, call.DownstreamMS)
			}
		}
		hit := readCall("bot", "k8s.pods_log", broker.AccessRead, args)
		if _, err := h(t.Context(), hit); err != nil || hit.DownstreamMS != 0 {
			t.Fatalf("cache hit downstream time %d, err %v", hit.DownstreamMS, err)
		}
		fail = true
		failed := readCall("bot", "k8s.pods_log", broker.AccessRead, map[string]any{"name": "b"})
		if _, err := h(t.Context(), failed); err == nil || failed.DownstreamMS != 42 {
			t.Fatalf("failed read downstream time %d, err %v", failed.DownstreamMS, err)
		}
	})
}

func TestReadCacheByteBudget(t *testing.T) {
	c := &ReadCache{MaxBytes: 100}
	big := strings.Repeat("x", 40)
	for i := range 5 {
		c.put(fmt.Sprint(i), &broker.Result{Content: []string{big}}, time.Now().Add(time.Duration(i+1)*time.Minute))
	}
	if c.bytes > 100 || len(c.entries) != 2 {
		t.Fatalf("budget not kept: %d bytes in %d entries", c.bytes, len(c.entries))
	}
	if _, ok := c.get("4", time.Now()); !ok {
		t.Fatal("newest entry evicted")
	}
	c.put("huge", &broker.Result{Content: []string{strings.Repeat("x", 200)}}, time.Now().Add(time.Hour))
	if _, ok := c.entries["huge"]; ok {
		t.Fatal("an entry over the whole budget was cached")
	}
}
