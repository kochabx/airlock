package connector

import (
	"cmp"
	"container/heap"
	"context"
	"encoding/json/v2"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"golang.org/x/sync/singleflight"
)

// ReadCache spares downstreams from repeated identical reads. Concurrent
// read calls with the same principal, tenant, credential and arguments
// share one downstream request; with a per-tool TTL the result is also
// reused for that many seconds. It sits after egress, so every caller's
// result is still redacted, budgeted and audited on its own; writes,
// plan executions and failures are never shared beyond the calls already
// in flight, and never cached.
type ReadCache struct {
	Observe bool
	// TTL returns the tool's cacheSeconds; 0 only coalesces in-flight calls.
	TTL func(name string) int
	// MaxEntries bounds the cache (default 1024).
	MaxEntries int
	// MaxBytes bounds the cached results' estimated size (default 64 MiB).
	MaxBytes int

	flight  singleflight.Group
	mu      sync.RWMutex
	entries map[string]*cached
	heap    expiryHeap
	bytes   int
}

const (
	defaultCacheEntries = 1024
	defaultCacheBytes   = 64 << 20
)

var readCacheRequests, _ = otel.Meter("airlock/connector").Int64Counter("airlock.read_cache.requests")

// readOutcome is what one shared downstream read hands every waiter.
type readOutcome struct {
	result       *broker.Result
	downstreamMS int64
}

type cached struct {
	key     string
	result  *broker.Result
	expires time.Time
	size    int
	index   int
}

type expiryHeap []*cached

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].expires.Before(h[j].expires) }
func (h expiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *expiryHeap) Push(x any) {
	item := x.(*cached)
	item.index = len(*h)
	*h = append(*h, item)
}
func (h *expiryHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*h = old[:n-1]
	return item
}

func (c *ReadCache) Middleware() broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			return c.Do(ctx, call, next)
		}
	}
}

// Do serves call through the cache, calling next for the downstream read.
func (c *ReadCache) Do(ctx context.Context, call *broker.Call, next broker.Handler) (*broker.Result, error) {
	if call.Kind != broker.KindTool || call.Binding.Access != broker.AccessRead || call.Executing {
		return next(ctx, call)
	}
	key, ok := readKey(call)
	if !ok {
		return next(ctx, call)
	}
	ttl := 0
	if c.TTL != nil {
		ttl = c.TTL(call.Binding.Name)
	}
	// Without a TTL nothing is cached: there is no lookup to hit or miss,
	// only in-flight calls to share.
	if ttl > 0 {
		if r, ok := c.get(key, time.Now()); ok {
			c.record(ctx, "hit")
			return r, nil
		}
		c.record(ctx, "miss")
	}
	// The shared request must not die with the first caller's context; the
	// tool's Control still bounds it with its timeout.
	shared := context.WithoutCancel(ctx)
	// The leader works on its own copy, taken before the shared request
	// starts, so the downstream time it records travels back to every
	// waiter instead of staying on the copy.
	leader := *call
	ch := c.flight.DoChan(key, func() (any, error) {
		c.record(ctx, "downstream")
		r, err := next(shared, &leader)
		if err == nil && r != nil && ttl > 0 {
			c.put(key, r, time.Now().Add(time.Duration(ttl)*time.Second))
		}
		return readOutcome{result: r, downstreamMS: leader.DownstreamMS}, err
	})
	select {
	case <-ctx.Done():
		c.record(ctx, "canceled")
		return nil, ctx.Err()
	case res := <-ch:
		if res.Shared {
			c.record(ctx, "shared")
		}
		out, _ := res.Val.(readOutcome)
		call.DownstreamMS = out.downstreamMS
		if res.Err != nil {
			return nil, res.Err
		}
		return clone(out.result), nil
	}
}

func (c *ReadCache) record(ctx context.Context, outcome string) {
	if c.Observe {
		readCacheRequests.Add(ctx, 1, metric.WithAttributes(attribute.String("outcome", outcome)))
	}
}

// readKey identifies calls whose downstream answer must be the same: same
// tool, caller, tenant, credential and arguments (after policy rewrites).
func readKey(call *broker.Call) (string, bool) {
	args, err := json.Marshal(call.Args, json.Deterministic(true))
	if err != nil {
		return "", false
	}
	parts := []string{
		call.Binding.Name, call.Binding.Connector, call.Binding.Fingerprint,
		call.Principal.Subject, call.Principal.Tenant, call.Binding.SecretRef, string(args),
	}
	return strings.Join(parts, "\x00"), true
}

func (c *ReadCache) get(key string, now time.Time) (*broker.Result, bool) {
	c.mu.RLock()
	e, ok := c.entries[key]
	if !ok || !now.Before(e.expires) {
		c.mu.RUnlock()
		return nil, false
	}
	r := e.result
	c.mu.RUnlock()
	return clone(r), true
}

// size estimates what a cached result holds in memory.
func size(r *broker.Result) int {
	n := len(r.Text)
	for _, part := range r.Content {
		n += len(part)
	}
	if r.Data != nil {
		if raw, err := json.Marshal(r.Data); err == nil {
			n += len(raw)
		}
	}
	return n
}

func (c *ReadCache) remove(key string) {
	if e, ok := c.entries[key]; ok {
		c.bytes -= e.size
		delete(c.entries, key)
		if e.index >= 0 && e.index < len(c.heap) {
			heap.Remove(&c.heap, e.index)
		}
	}
}

// put caches r. When the entry or byte budget is exceeded, expired
// entries go first, then those closest to expiry.
func (c *ReadCache) put(key string, r *broker.Result, expires time.Time) {
	n := size(r)
	maxBytes := cmp.Or(c.MaxBytes, defaultCacheBytes)
	if n > maxBytes {
		return
	}
	maxEntries := cmp.Or(c.MaxEntries, defaultCacheEntries)
	stored := clone(r)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]*cached{}
	}
	c.remove(key)
	if len(c.entries) >= maxEntries || c.bytes+n > maxBytes {
		now := time.Now()
		for len(c.heap) > 0 && !now.Before(c.heap[0].expires) {
			top := heap.Pop(&c.heap).(*cached)
			c.bytes -= top.size
			delete(c.entries, top.key)
		}
		for len(c.heap) > 0 && (len(c.entries) >= maxEntries || c.bytes+n > maxBytes) {
			top := heap.Pop(&c.heap).(*cached)
			c.bytes -= top.size
			delete(c.entries, top.key)
		}
	}
	e := &cached{key: key, result: stored, expires: expires, size: n}
	c.entries[key] = e
	heap.Push(&c.heap, e)
	c.bytes += n
}

// clone gives each caller its own Result, so no stage can change what
// another caller (or the cache) holds. Data is downstream JSON that egress
// only reads.
func clone(r *broker.Result) *broker.Result {
	if r == nil {
		return nil
	}
	out := *r
	out.Content = slices.Clone(r.Content)
	out.Metadata = maps.Clone(r.Metadata)
	return &out
}
