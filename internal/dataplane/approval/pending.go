package approval

import (
	"context"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/plans"
	"time"
)

// PendingPlans signals a change to the plans waiting for approval after
// every successful write that can move a plan into or out of Planned.
// Notify must not block.
type PendingPlans struct {
	plans.Store
	Notify func(controlplane.PendingKind)
}

func (p PendingPlans) Create(ctx context.Context, plan plans.Plan) (plans.Plan, error) {
	out, err := p.Store.Create(ctx, plan)
	if err == nil {
		p.Notify(controlplane.PendingPlans)
	}
	return out, err
}

func (p PendingPlans) Approve(ctx context.Context, id string, reviewer plans.Reviewer) (plans.Plan, error) {
	out, err := p.Store.Approve(ctx, id, reviewer)
	if err == nil {
		p.Notify(controlplane.PendingPlans)
	}
	return out, err
}

func (p PendingPlans) Reject(ctx context.Context, id string, reviewer plans.Reviewer) error {
	err := p.Store.Reject(ctx, id, reviewer)
	if err == nil {
		p.Notify(controlplane.PendingPlans)
	}
	return err
}

func (p PendingPlans) BreakGlass(ctx context.Context, id string, reviewer plans.Reviewer, reason string) (plans.Plan, error) {
	out, err := p.Store.BreakGlass(ctx, id, reviewer, reason)
	if err == nil {
		p.Notify(controlplane.PendingPlans)
	}
	return out, err
}

func (p PendingPlans) Expire(ctx context.Context, now time.Time) ([]plans.Plan, error) {
	out, err := p.Store.Expire(ctx, now)
	if err == nil && len(out) > 0 {
		p.Notify(controlplane.PendingPlans)
	}
	return out, err
}

// PendingGrants signals a change to the JIT windows after every write
// (requests, approvals, revocations, withdrawals). Notify must not block.
type PendingGrants struct {
	plans.GrantStore
	Notify func(controlplane.PendingKind)
}

func (g PendingGrants) CreateGrant(ctx context.Context, grant plans.Grant) (plans.Grant, error) {
	out, err := g.GrantStore.CreateGrant(ctx, grant)
	if err == nil {
		g.Notify(controlplane.PendingGrants)
	}
	return out, err
}

func (g PendingGrants) UpdateGrant(ctx context.Context, id string, apply func(*plans.Grant) error) (plans.Grant, error) {
	out, err := g.GrantStore.UpdateGrant(ctx, id, apply)
	if err == nil {
		g.Notify(controlplane.PendingGrants)
	}
	return out, err
}

func (g PendingGrants) ActiveGrants(ctx context.Context, subject string, now time.Time) ([]plans.Grant, error) {
	if store, ok := g.GrantStore.(plans.ActiveGrantStore); ok {
		return store.ActiveGrants(ctx, subject, now)
	}
	return g.GrantStore.Grants(ctx, subject)
}
