package connector

import (
	"context"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"golang.org/x/time/rate"
)

// LocalLimiter is a per-process token bucket limiter. Its table is
// bounded: buckets that refilled completely (idle keys) are swept, and once
// MaxKeys live buckets exist new keys are refused (fail closed) rather than
// evicting a key that is under load.
type LocalLimiter struct {
	// MaxKeys bounds the table (default 100000).
	MaxKeys int

	mu      sync.Mutex
	buckets map[string]*rate.Limiter
	swept   time.Time
}

const (
	defaultLimiterKeys = 100000
	readQuotaMaxWait   = time.Second
)

func (l *LocalLimiter) bucketLocked(key string, perSecond int, now time.Time) (*rate.Limiter, bool) {
	if l.buckets == nil {
		l.buckets, l.swept = map[string]*rate.Limiter{}, now
	}
	limit := l.MaxKeys
	if limit <= 0 {
		limit = defaultLimiterKeys
	}
	bucket, ok := l.buckets[key]
	if !ok && (len(l.buckets) >= limit || now.Sub(l.swept) > time.Minute) {
		for k, b := range l.buckets {
			if b.TokensAt(now) >= float64(b.Burst()) {
				delete(l.buckets, k)
			}
		}
		l.swept = now
		if len(l.buckets) >= limit {
			return nil, false
		}
	}
	if !ok || bucket.Limit() != rate.Limit(perSecond) {
		bucket = rate.NewLimiter(rate.Limit(perSecond), perSecond)
		l.buckets[key] = bucket
	}
	return bucket, true
}

func (l *LocalLimiter) Allow(_ context.Context, key string, perSecond int) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	bucket, ok := l.bucketLocked(key, perSecond, now)
	if !ok {
		return false, nil
	}
	return bucket.AllowN(now, 1), nil
}

// AllowWait reserves one token if it can be granted within maxWait, smoothing
// short read-only bursts instead of failing immediately.
func (l *LocalLimiter) AllowWait(ctx context.Context, key string, perSecond int, maxWait time.Duration) (bool, error) {
	l.mu.Lock()
	now := time.Now()
	bucket, ok := l.bucketLocked(key, perSecond, now)
	if !ok {
		l.mu.Unlock()
		return false, nil
	}
	r := bucket.ReserveN(now, 1)
	if !r.OK() {
		l.mu.Unlock()
		return false, nil
	}
	delay := r.DelayFrom(now)
	if delay <= 0 {
		l.mu.Unlock()
		return true, nil
	}
	if delay > maxWait {
		r.CancelAt(now)
		l.mu.Unlock()
		return false, nil
	}
	l.mu.Unlock()

	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		r.Cancel()
		return false, ctx.Err()
	case <-timer.C:
		return true, nil
	}
}

type waitLimiter interface {
	AllowWait(ctx context.Context, key string, perSecond int, maxWait time.Duration) (bool, error)
}

type batchLimiter interface {
	AllowBatch(ctx context.Context, keys []string, limits []int) (int, error)
}

// Quotas are cluster-wide limits per second on three dimensions. Zero
// disables a dimension; per-tool limits come from each binding.
type Quotas struct {
	PerTool      func(ctx context.Context, name string) int
	PerPrincipal int
	Global       int
}

// QuotaMiddleware rejects calls over any quota. A limiter error fails closed.
func QuotaMiddleware(limiter broker.Limiter, quotas Quotas) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			checks := []struct {
				key   string
				limit int
			}{
				{"global", quotas.Global},
				{"principal:" + call.Principal.Subject, quotas.PerPrincipal},
			}
			if quotas.PerTool != nil {
				checks = append(checks, struct {
					key   string
					limit int
				}{"tool:" + call.Binding.Name, quotas.PerTool(ctx, call.Binding.Name)})
			}
			wl, canWait := limiter.(waitLimiter)
			allowReadWait := canWait && call.Binding.Access == broker.AccessRead
			if !allowReadWait {
				if bl, canBatch := limiter.(batchLimiter); canBatch {
					var keys []string
					var limits []int
					for _, check := range checks {
						if check.limit > 0 {
							keys = append(keys, check.key)
							limits = append(limits, check.limit)
						}
					}
					if len(keys) > 1 {
						failedIdx, err := bl.AllowBatch(ctx, keys, limits)
						if err != nil {
							if ctx.Err() != nil {
								return nil, ctx.Err()
							}
							return nil, &broker.Rejection{
								Outcome: broker.OutcomeRateLimited,
								Reason:  "limiter_unavailable",
								Message: "rate limiter unavailable",
								Err:     err,
							}
						}
						if failedIdx >= 0 {
							return nil, broker.Deny(
								broker.OutcomeRateLimited,
								broker.ReasonQuotaPrefix+keys[failedIdx],
								"rate limit exceeded",
							)
						}
						return next(ctx, call)
					}
				}
			}
			for _, check := range checks {
				if check.limit <= 0 {
					continue
				}
				var (
					ok  bool
					err error
				)
				if allowReadWait {
					ok, err = wl.AllowWait(ctx, check.key, check.limit, readQuotaMaxWait)
				} else {
					ok, err = limiter.Allow(ctx, check.key, check.limit)
				}
				if err != nil {
					if ctx.Err() != nil {
						return nil, ctx.Err()
					}
					return nil, &broker.Rejection{
						Outcome: broker.OutcomeRateLimited,
						Reason:  "limiter_unavailable",
						Message: "rate limiter unavailable",
						Err:     err,
					}
				}
				if !ok {
					return nil, broker.Deny(
						broker.OutcomeRateLimited,
						broker.ReasonQuotaPrefix+check.key,
						"rate limit exceeded",
					)
				}
			}
			return next(ctx, call)
		}
	}
}
