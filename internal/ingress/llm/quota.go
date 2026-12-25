package llm

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

// QuotaTracker enforces per-principal RPM, per-principal TPM, and per-tenant TPM
// using the gateway storage mode’s counter.
type QuotaTracker struct {
	Quotas  Quotas
	Counter broker.Counter
}

func NewQuotaTracker(q Quotas, counter broker.Counter) *QuotaTracker {
	return &QuotaTracker{Quotas: q, Counter: counter}
}

// CheckRPM increments and checks the per-principal requests-per-minute budget.
func (q *QuotaTracker) CheckRPM(ctx context.Context, principal broker.Principal) error {
	if q == nil || q.Quotas.RPMPerPrincipal <= 0 {
		return nil
	}
	minute := time.Now().UTC().Format("200601021504")
	key := fmt.Sprintf("llm:rpm:{%s}:%s", principal.Subject, minute)
	n, err := q.increment(ctx, key, 1)
	if err != nil {
		return err
	}
	if n > int64(q.Quotas.RPMPerPrincipal) {
		return fmt.Errorf("llm rpm quota exceeded (%d/%d)", n, q.Quotas.RPMPerPrincipal)
	}
	return nil
}

// ReserveTokens atomically holds the estimated input budget in the current
// window. Settlement uses the same window even if the response crosses it.
func (q *QuotaTracker) ReserveTokens(ctx context.Context, principal broker.Principal, estimate int) (func(int), error) {
	if q == nil || q.Quotas.TokensPerMinutePrincipal <= 0 {
		return func(int) {}, nil
	}
	window := time.Now().UTC().Truncate(time.Minute)
	key := fmt.Sprintf("llm:tpm:p:{%s}:%s", principal.Subject, window.Format("200601021504"))
	total, err := q.increment(ctx, key, int64(estimate))
	if err != nil {
		return nil, err
	}
	settle := func(actual int) {
		delta := int64(actual - estimate)
		if delta == 0 || time.Since(window) >= 2*time.Minute {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_, _ = q.increment(cleanup, key, delta)
	}
	if total > int64(q.Quotas.TokensPerMinutePrincipal) {
		settle(0)
		return nil, fmt.Errorf("principal tpm quota exceeded (%d/%d)", total, q.Quotas.TokensPerMinutePrincipal)
	}
	return settle, nil
}

func (q *QuotaTracker) increment(ctx context.Context, key string, delta int64) (int64, error) {
	if q.Counter == nil {
		return 0, errors.New("LLM quota counter is unavailable")
	}
	return q.Counter.IncrBy(ctx, key, delta, 2*time.Minute)
}
