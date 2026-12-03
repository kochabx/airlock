package approval

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"airlock/internal/broker"
)

// BreakGlassRole is required to approve a plan without its quorum.
const BreakGlassRole = "break-glass"

// Desk implements broker.PlanDesk for human reviewers.
type Desk struct {
	Store Store
	// TOTP, when set, checks the reviewer's code before approve and
	// break-glass count.
	TOTP *TOTP
	// OnApproved runs when a review moves a plan to Approved (quorum
	// reached or break-glass), e.g. to execute it in the background.
	OnApproved func(planID string)
}

func (d Desk) approved(plan Plan) {
	if d.OnApproved != nil && plan.State == Approved {
		d.OnApproved(plan.ID)
	}
}

var _ broker.PlanDesk = Desk{}

func reviewError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, broker.ErrTOTPInvalid):
		return err
	case errors.Is(err, ErrUnavailable):
		return fmt.Errorf("%w: %v", broker.ErrPlanNotFound, err)
	case errors.Is(err, ErrRole), errors.Is(err, ErrSelfReview):
		return fmt.Errorf("%w: %v", broker.ErrReviewDenied, err)
	}
	return fmt.Errorf("%w: %v", broker.ErrPlanConflict, err)
}

func reviewer(p broker.Principal) Reviewer { return Reviewer{Subject: p.Subject, Roles: p.Roles} }

func (d Desk) List(_ context.Context, q broker.PlanQuery) ([]any, error) {
	plans, err := d.Store.List(Filter{State: State(q.State), Owner: q.Owner, Tool: q.Tool, Limit: q.Limit})
	if err != nil {
		return nil, err
	}
	out := make([]any, len(plans))
	for i, p := range plans {
		out[i] = p
	}
	return out, nil
}

func (d Desk) View(_ context.Context, id string) (any, error) {
	plan, err := d.Store.Get(id)
	return plan, reviewError(err)
}

func (d Desk) Approve(ctx context.Context, id string, p broker.Principal, totp string) error {
	if err := d.TOTP.Verify(ctx, p.Subject, totp); err != nil {
		return err
	}
	plan, err := d.Store.Approve(id, reviewer(p))
	if err == nil {
		d.approved(plan)
	}
	return reviewError(err)
}

func (d Desk) Reject(_ context.Context, id string, p broker.Principal) error {
	return reviewError(d.Store.Reject(id, reviewer(p)))
}

func (d Desk) BreakGlass(ctx context.Context, id string, p broker.Principal, reason, totp string) error {
	if !slices.Contains(p.Roles, BreakGlassRole) {
		return fmt.Errorf("%w: break-glass role required", broker.ErrReviewDenied)
	}
	if err := d.TOTP.Verify(ctx, p.Subject, totp); err != nil {
		return err
	}
	plan, err := d.Store.BreakGlass(id, reviewer(p), reason)
	if err == nil {
		d.approved(plan)
	}
	return reviewError(err)
}

func (d Desk) Resolve(_ context.Context, id, state, executionID string) error {
	return reviewError(d.Store.Resolve(id, State(state), executionID))
}
