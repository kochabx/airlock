package connector

import (
	"cmp"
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
	mu      sync.Mutex
	entries map[string]cached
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
	result  *broker.Result
	expires time.Time
	size    int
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
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	if !now.Before(e.expires) {
		c.remove(key)
		return nil, false
	}
	return clone(e.result), true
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
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]cached{}
	}
	c.remove(key)
	if len(c.entries) >= maxEntries || c.bytes+n > maxBytes {
		now := time.Now()
		for k, e := range c.entries {
			if !now.Before(e.expires) {
				c.remove(k)
			}
		}
		for len(c.entries) >= maxEntries || c.bytes+n > maxBytes {
			oldest, at := "", time.Time{}
			for k, e := range c.entries {
				if oldest == "" || e.expires.Before(at) {
					oldest, at = k, e.expires
				}
			}
			c.remove(oldest)
		}
	}
	c.entries[key] = cached{result: clone(r), expires: expires, size: n}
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
