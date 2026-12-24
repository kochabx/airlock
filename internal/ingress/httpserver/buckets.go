package httpserver

import (
	"slices"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const MaxBuckets = 10000

// Buckets is a bounded table of token buckets.
type Buckets struct {
	Every rate.Limit
	Burst int

	mu    sync.Mutex
	table map[string]*rate.Limiter
	swept time.Time
}

// Len returns the number of tracked keys in the table.
func (b *Buckets) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.table)
}

func (b *Buckets) Allow(keys ...string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if b.table == nil {
		b.table, b.swept = map[string]*rate.Limiter{}, now
	}
	if now.Sub(b.swept) > time.Hour || (len(b.table)+len(keys) > MaxBuckets && now.Sub(b.swept) >= time.Second) {
		for key, l := range b.table {
			if l.TokensAt(now) >= float64(b.Burst) {
				delete(b.table, key)
			}
		}
		b.swept = now
	}
	missing := make(map[string]struct{})
	for _, key := range keys {
		limiter := b.table[key]
		if limiter == nil {
			missing[key] = struct{}{}
			continue
		}
		if limiter.TokensAt(now) < 1 {
			return false
		}
	}
	if len(b.table)+len(missing) > MaxBuckets || len(missing) > 0 && b.Burst < 1 {
		return false
	}
	for key := range missing {
		b.table[key] = rate.NewLimiter(b.Every, b.Burst)
	}
	for i, key := range keys {
		if !slices.Contains(keys[:i], key) {
			b.table[key].AllowN(now, 1)
		}
	}
	return true
}
