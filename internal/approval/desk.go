package approval

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"airlock/internal/broker"
)

// Desk implements broker.PlanDesk for human reviewers.
type Desk struct {
	Store Store
	// TOTP, when set, checks the reviewer's code before approve and
	// break-glass count.
	TOTP *TOTP
	// OnApproved runs when a review moves a plan to Approved (quorum
	// reached or break-glass), e.g. to execute it in the background.
	OnApproved func(ctx context.Context, planID string)
}

func (d Desk) approved(ctx context.Context, plan Plan) {
	if d.OnApproved != nil && plan.State == Approved {
		d.OnApproved(ctx, plan.ID)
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

func reviewer(p broker.Principal) Reviewer {
	return Reviewer{Subject: p.Subject, Roles: p.Roles, AllowedEnvs: p.AllowedEnvs}
}

func (d Desk) List(ctx context.Context, q broker.PlanQuery) ([]any, error) {
	plans, err := d.Store.List(ctx, Filter{State: State(q.State), Owner: q.Owner, Tool: q.Tool, Limit: q.Limit})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(plans))
	for _, p := range plans {
		if !p.serviceRequest() || p.serviceReviewer(reviewer(q.Reviewer)) {
			out = append(out, p)
		}
	}
	return out, nil
}

func (d Desk) View(ctx context.Context, id string, actor broker.Principal) (any, error) {
	plan, err := d.Store.Get(ctx, id)
	if err == nil && plan.serviceRequest() && !plan.serviceReviewer(reviewer(actor)) {
		return nil, broker.ErrPlanNotFound
	}
	return plan, reviewError(err)
}

func (d Desk) Approve(ctx context.Context, id string, p broker.Principal, totp string) error {
	if _, err := d.View(ctx, id, p); err != nil {
		return err
	}
	if err := d.TOTP.Verify(ctx, p.Subject, totp); err != nil {
		return err
	}
	plan, err := d.Store.Approve(ctx, id, reviewer(p))
	if err == nil {
		d.approved(ctx, plan)
	}
	return reviewError(err)
}

func (d Desk) Reject(ctx context.Context, id string, p broker.Principal) error {
	return reviewError(d.Store.Reject(ctx, id, reviewer(p)))
}

func (d Desk) BreakGlass(ctx context.Context, id string, p broker.Principal, reason, totp string) error {
	if !slices.Contains(p.Roles, broker.RoleBreakGlass) {
		return fmt.Errorf("%w: break-glass role required", broker.ErrReviewDenied)
	}
	if err := d.TOTP.Verify(ctx, p.Subject, totp); err != nil {
		return err
	}
	plan, err := d.Store.BreakGlass(ctx, id, reviewer(p), reason)
	if err == nil {
		d.approved(ctx, plan)
	}
	return reviewError(err)
}

func (d Desk) Resolve(ctx context.Context, id, state, executionID string) error {
	return reviewError(d.Store.Resolve(ctx, id, State(state), executionID))
}
