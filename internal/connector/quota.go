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

const defaultLimiterKeys = 100000

func (l *LocalLimiter) Allow(_ context.Context, key string, perSecond int) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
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
			return false, nil
		}
	}
	if !ok || bucket.Limit() != rate.Limit(perSecond) {
		bucket = rate.NewLimiter(rate.Limit(perSecond), perSecond)
		l.buckets[key] = bucket
	}
	return bucket.AllowN(now, 1), nil
}

// Quotas are cluster-wide limits per second on four dimensions. Zero
// disables a dimension; per-tool limits come from each binding.
type Quotas struct {
	PerTool      func(ctx context.Context, name string) int
	PerPrincipal int
	PerTenant    int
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
				{"tenant:" + call.Principal.Tenant, quotas.PerTenant},
				{"principal:" + call.Principal.Subject, quotas.PerPrincipal},
			}
			if quotas.PerTool != nil {
				checks = append(checks, struct {
					key   string
					limit int
				}{"tool:" + call.Binding.Name, quotas.PerTool(ctx, call.Binding.Name)})
			}
			for _, check := range checks {
				if check.limit <= 0 {
					continue
				}
				ok, err := limiter.Allow(ctx, check.key, check.limit)
				if err != nil {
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
