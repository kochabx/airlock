package approval

import (
	"context"
	"errors"
	"fmt"
	"github.com/kochabx/airlock/internal/broker/plans"
	"slices"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

// Desk implements PlanDesk for human reviewers.
type Desk struct {
	Store plans.Store
	// TOTP, when set, checks the reviewer's code before approve and
	// break-glass count.
	TOTP *TOTP
	// OnApproved runs when a review moves a plan to Approved (quorum
	// reached or break-glass), e.g. to execute it in the background.
	OnApproved func(ctx context.Context, planID string)
}

func (d Desk) approved(ctx context.Context, plan plans.Plan) {
	if d.OnApproved != nil && plan.State == plans.Approved {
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
	case errors.Is(err, plans.ErrUnavailable):
		return fmt.Errorf("%w: %w", broker.ErrPlanNotFound, err)
	case errors.Is(err, plans.ErrRole), errors.Is(err, plans.ErrSelfReview):
		return fmt.Errorf("%w: %w", broker.ErrReviewDenied, err)
	case errors.Is(err, plans.ErrTransition), errors.Is(err, broker.ErrPlanConflict):
		return fmt.Errorf("%w: %w", broker.ErrPlanConflict, err)
	}
	// A store failure (database, Redis) is not a state conflict: keep it
	// as is, so the HTTP layer logs it and answers 5xx.
	return err
}

func reviewer(p broker.Principal) plans.Reviewer {
	return plans.Reviewer{Subject: p.Subject, SystemRoles: p.SystemRoles, AllowedScopes: p.AllowedScopes}
}

func (d Desk) List(ctx context.Context, q broker.PlanQuery) ([]broker.PlanView, error) {
	actor := reviewer(q.Reviewer)
	list, err := d.Store.List(ctx, plans.Filter{
		Reviewer: &actor, State: plans.State(q.State), Owner: q.Owner, Tool: q.Tool, Limit: q.Limit,
	})
	if err != nil {
		return nil, err
	}
	out := make([]broker.PlanView, 0, len(list))
	for _, p := range list {
		if p.VisibleTo(actor) {
			out = append(out, p.View())
		}
	}
	return out, nil
}

func (d Desk) View(ctx context.Context, id string, actor broker.Principal) (broker.PlanView, error) {
	plan, err := d.Store.Inspect(ctx, id)
	if err != nil {
		return broker.PlanView{}, reviewError(err)
	}
	if !plan.VisibleTo(reviewer(actor)) {
		return broker.PlanView{}, broker.ErrPlanNotFound
	}
	return plan.View(), nil
}

func (d Desk) Approve(ctx context.Context, id string, p broker.Principal, totp string) error {
	return d.approve(ctx, id, p, totp, nil)
}

func (d Desk) approve(ctx context.Context, id string, p broker.Principal, totp string, beforeVerify func() error) error {
	plan, err := d.Store.Get(ctx, id)
	if err != nil {
		return reviewError(err)
	}
	if !plan.VisibleTo(reviewer(p)) {
		return broker.ErrPlanNotFound
	}
	// State, self-review and role checks come before the single-use TOTP
	// code is consumed, so a doomed request never burns a code.
	if err := plan.Reviewable(reviewer(p)); err != nil {
		return reviewError(err)
	}
	if beforeVerify != nil {
		if err := beforeVerify(); err != nil {
			return err
		}
	}
	if err := d.TOTP.Verify(ctx, p.Subject, totp); err != nil {
		return err
	}
	plan, err = d.Store.Approve(ctx, id, reviewer(p))
	if err == nil {
		d.approved(ctx, plan)
	}
	return reviewError(err)
}

func (d Desk) Reject(ctx context.Context, id string, p broker.Principal) error {
	return reviewError(d.Store.Reject(ctx, id, reviewer(p)))
}

func (d Desk) BreakGlass(ctx context.Context, id string, p broker.Principal, reason, totp string) error {
	plan, err := d.Store.Get(ctx, id)
	if err != nil {
		return reviewError(err)
	}
	actor := reviewer(p)
	if err := plan.BreakGlassable(actor, reason); err != nil {
		return reviewError(err)
	}
	if err := d.TOTP.Verify(ctx, p.Subject, totp); err != nil {
		return err
	}
	plan, err = d.Store.BreakGlass(ctx, id, actor, reason)
	if err == nil {
		d.approved(ctx, plan)
	}
	return reviewError(err)
}

// Resolve settles a plan whose outcome is unknown. The actor must be an
// approver other than the plan's owner: nobody settles their own change.
func (d Desk) Resolve(ctx context.Context, id string, actor broker.Principal, state, executionID string) error {
	if !slices.Contains(actor.SystemRoles, iam.RoleApprover) {
		return fmt.Errorf("%w: approver role required", broker.ErrReviewDenied)
	}
	plan, err := d.Store.Get(ctx, id)
	if err != nil {
		return reviewError(err)
	}
	if plan.Owner == actor.Subject {
		return reviewError(plans.ErrSelfReview)
	}
	if !plan.VisibleTo(reviewer(actor)) {
		return broker.ErrPlanNotFound
	}
	return reviewError(d.Store.Resolve(ctx, id, plans.State(state), executionID))
}
