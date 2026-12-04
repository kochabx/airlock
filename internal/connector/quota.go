package connector

import (
	"context"
	"sync"

	"airlock/internal/broker"
	"golang.org/x/time/rate"
)

// Limiter grants one event for key at up to perSecond events per second.
// Implementations may be process-local or shared by every replica.
type Limiter interface {
	Allow(ctx context.Context, key string, perSecond int) (bool, error)
}

// LocalLimiter is a per-process token bucket limiter.
type LocalLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rate.Limiter
}

func (l *LocalLimiter) Allow(_ context.Context, key string, perSecond int) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = map[string]*rate.Limiter{}
	}
	bucket, ok := l.buckets[key]
	if !ok || bucket.Limit() != rate.Limit(perSecond) {
		bucket = rate.NewLimiter(rate.Limit(perSecond), perSecond)
		l.buckets[key] = bucket
	}
	return bucket.Allow(), nil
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
func QuotaMiddleware(limiter Limiter, quotas Quotas) broker.Middleware {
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
