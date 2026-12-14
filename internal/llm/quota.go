package llm

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

// QuotaTracker enforces per-principal RPM, per-principal TPM, and per-tenant TPM
// using a shared broker.Counter (Redis in HA mode) or a bounded in-memory window.
type QuotaTracker struct {
	Quotas  Quotas
	Counter broker.Counter

	mu    sync.Mutex
	local map[string]localBucket
}

type localBucket struct {
	count   int64
	expires time.Time
}

func NewQuotaTracker(q Quotas, counter broker.Counter) *QuotaTracker {
	return &QuotaTracker{
		Quotas:  q,
		Counter: counter,
		local:   make(map[string]localBucket),
	}
}

// CheckRPM increments and checks the per-principal requests-per-minute budget.
func (q *QuotaTracker) CheckRPM(ctx context.Context, principal broker.Principal) error {
	if q == nil || q.Quotas.RPMPerPrincipal <= 0 {
		return nil
	}
	minute := time.Now().UTC().Format("200601021504")
	key := fmt.Sprintf("llm:rpm:{%s}:%s", principal.Subject, minute)
	n, err := q.incr(ctx, key, 1, 2*time.Minute)
	if err != nil {
		return err
	}
	if n > int64(q.Quotas.RPMPerPrincipal) {
		return fmt.Errorf("llm rpm quota exceeded (%d/%d)", n, q.Quotas.RPMPerPrincipal)
	}
	return nil
}

// CheckTokens checks whether principal and tenant still have TPM budget before
// dispatching a request.
func (q *QuotaTracker) CheckTokens(ctx context.Context, principal broker.Principal, estimatedInput int) error {
	if q == nil {
		return nil
	}
	minute := time.Now().UTC().Format("200601021504")
	if q.Quotas.TokensPerMinutePrincipal > 0 {
		key := fmt.Sprintf("llm:tpm:p:{%s}:%s", principal.Subject, minute)
		cur, err := q.get(ctx, key)
		if err != nil {
			return err
		}
		if cur+int64(estimatedInput) > int64(q.Quotas.TokensPerMinutePrincipal) {
			return fmt.Errorf("principal tpm quota exceeded (%d/%d)", cur, q.Quotas.TokensPerMinutePrincipal)
		}
	}
	if q.Quotas.TokensPerMinuteTenant > 0 && principal.Tenant != "" {
		key := fmt.Sprintf("llm:tpm:t:{%s}:%s", principal.Tenant, minute)
		cur, err := q.get(ctx, key)
		if err != nil {
			return err
		}
		if cur+int64(estimatedInput) > int64(q.Quotas.TokensPerMinuteTenant) {
			return fmt.Errorf("tenant tpm quota exceeded (%d/%d)", cur, q.Quotas.TokensPerMinuteTenant)
		}
	}
	return nil
}

// RecordTokens records consumed tokens against the principal and tenant TPM windows.
func (q *QuotaTracker) RecordTokens(ctx context.Context, principal broker.Principal, total int) {
	if q == nil || total <= 0 {
		return
	}
	minute := time.Now().UTC().Format("200601021504")
	if q.Quotas.TokensPerMinutePrincipal > 0 {
		key := fmt.Sprintf("llm:tpm:p:{%s}:%s", principal.Subject, minute)
		_, _ = q.incrBy(ctx, key, int64(total), 2*time.Minute)
	}
	if q.Quotas.TokensPerMinuteTenant > 0 && principal.Tenant != "" {
		key := fmt.Sprintf("llm:tpm:t:{%s}:%s", principal.Tenant, minute)
		_, _ = q.incrBy(ctx, key, int64(total), 2*time.Minute)
	}
}

func (q *QuotaTracker) incr(ctx context.Context, key string, delta int, ttl time.Duration) (int64, error) {
	if q.Counter != nil && delta == 1 {
		return q.Counter.Incr(ctx, key, ttl)
	}
	return q.incrBy(ctx, key, int64(delta), ttl)
}

func (q *QuotaTracker) incrBy(ctx context.Context, key string, delta int64, ttl time.Duration) (int64, error) {
	if q.Counter != nil {
		return q.Counter.IncrBy(ctx, key, delta, ttl)
	}
	return q.incrLocal(key, int(delta), ttl), nil
}

func (q *QuotaTracker) get(ctx context.Context, key string) (int64, error) {
	if q.Counter != nil {
		return q.Counter.Get(ctx, key)
	}
	return q.getLocal(key), nil
}

func (q *QuotaTracker) incrLocal(key string, delta int, ttl time.Duration) int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	if len(q.local) > 4096 {
		for k, b := range q.local {
			if now.After(b.expires) {
				delete(q.local, k)
			}
		}
		if len(q.local) >= 8192 {
			if _, exists := q.local[key]; !exists {
				return int64(delta)
			}
		}
	}
	b := q.local[key]
	if now.After(b.expires) {
		b = localBucket{expires: now.Add(ttl)}
	}
	b.count += int64(delta)
	q.local[key] = b
	return b.count
}

func (q *QuotaTracker) getLocal(key string) int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	b, ok := q.local[key]
	if !ok || time.Now().After(b.expires) {
		return 0
	}
	return b.count
}
