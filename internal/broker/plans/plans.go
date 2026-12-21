// Package plans is the plan and access-window domain: the state machine
// every approval entry point and every store applies, and the store ports.
// It depends only on broker, so adapters in internal/storage implement it
// without importing the approval workflow.
package plans

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

// State is a plan's lifecycle state.
type State string

const (
	Planned   State = "planned"
	Approved  State = "approved"
	Rejected  State = "rejected"
	Expired   State = "expired"
	Executing State = "executing"
	Succeeded State = "succeeded"
	Failed    State = "failed"
	Unknown   State = "unknown" // outcome uncertain; never retried automatically
)

// Review actions applied to plans and tool reviews.
const (
	ActionApprove = "approve"
	ActionReject  = "reject"
)

// Claimed reports whether execution has started.
func (s State) Claimed() bool {
	return s == Executing || s == Succeeded || s == Failed || s == Unknown
}

// Final reports whether s is a terminal execution outcome.
func (s State) Final() bool { return s == Succeeded || s == Failed || s == Unknown }

// Retention is how long finished plans and grants outlive their expiry.
const Retention = 24 * time.Hour

// Clock reads the current time. The zero value is time.Now, so stores and
// desks work unconfigured while tests can pin time without sleeping.
type Clock func() time.Time

// Now returns c's time, or the wall clock when c is nil.
func (c Clock) Now() time.Time {
	if c == nil {
		return time.Now()
	}
	return c()
}

// Reviewer is an authenticated approver.
type Reviewer struct {
	AllowedScopes map[string][]string
	Subject       string
	SystemRoles   []string
}

type Approval struct {
	Subject string    `json:"subject"`
	At      time.Time `json:"at"`
}

type Plan struct {
	ID               string
	TraceID          string
	Owner            string
	Tool             string
	Impact           string
	Args             map[string]any
	Hash             string
	PolicyVersion    string
	Created          time.Time
	Expires          time.Time
	NeedsApproval    bool
	Quorum           int
	ApproverRoles    []string
	DryRun           string
	State            State
	Approvals        []Approval
	BreakGlass       bool
	BreakGlassReason string
	ExecutionID      string
	Result           any
	Connector        string
	ReviewScopes     map[string][]string `json:",omitzero"`
	// Requester is the identity the plan was created under (no session), so
	// an approved plan can be executed in the background as its owner.
	Requester *broker.Principal `json:",omitzero"`
	// LarkMessageID is the approval card to update in place.
	LarkMessageID string `json:",omitzero"`
}

// ApprovedBy lists the subjects who approved the plan.
func (p Plan) ApprovedBy() []string {
	out := make([]string, 0, len(p.Approvals))
	for _, a := range p.Approvals {
		out = append(out, a.Subject)
	}
	return out
}

// Hash binds a plan to its tool, canonical arguments, target and policy version,
// so any drift between approval and execution invalidates it.
func Hash(tool string, args map[string]any, target, policyVersion string) (string, error) {
	raw, err := json.Marshal(
		map[string]any{"tool": tool, "args": args, "target": target, "policy_version": policyVersion},
		json.Deterministic(true),
	)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

var (
	ErrUnavailable = errors.New("plan missing or expired")
	ErrTransition  = errors.New("plan is not in a state that allows this action")
	ErrSelfReview  = errors.New("requester cannot review their own plan")
	ErrRole        = errors.New("reviewer lacks a required approver role")
)

// Filter selects plans for review queues and reconciliation.
type Filter struct {
	Reviewer *Reviewer
	State    State
	Owner    string
	// Owners, when set, matches plans of any of these owners.
	Owners        []string
	Tool          string
	WithRequester bool
	// CreatedBefore pages backwards: only plans created before it match.
	CreatedBefore time.Time
	Limit         int // default 100, at most 200
}

// Match reports whether p passes every non-empty filter field.
func (f Filter) Match(p Plan) bool {
	return (f.State == "" || p.State == f.State) && (f.Owner == "" || p.Owner == f.Owner) &&
		(f.Owners == nil || slices.Contains(f.Owners, p.Owner)) &&
		(f.Tool == "" || p.Tool == f.Tool) && (!f.WithRequester || p.Requester != nil) &&
		(f.CreatedBefore.IsZero() || p.Created.Before(f.CreatedBefore)) && (f.Reviewer == nil || p.VisibleTo(*f.Reviewer))
}

// Cap is the effective result limit.
func (f Filter) Cap() int {
	switch {
	case f.Limit <= 0:
		return 100
	case f.Limit > 200:
		return 200
	}
	return f.Limit
}

// Store keeps plans.
type Store interface {
	Create(ctx context.Context, plan Plan) (Plan, error)
	Get(ctx context.Context, id string) (Plan, error)
	// Inspect returns any stored plan by id for read-only review, including
	// rejected or expired plans that are still retained before Sweep.
	Inspect(ctx context.Context, id string) (Plan, error)
	// Approve records one approval; the plan becomes Approved at its quorum.
	Approve(ctx context.Context, id string, reviewer Reviewer) (Plan, error)
	Reject(ctx context.Context, id string, reviewer Reviewer) error
	// BreakGlass approves an emergency plan without quorum and flags it for review.
	BreakGlass(ctx context.Context, id string, reviewer Reviewer, reason string) (Plan, error)
	// Claim atomically moves an executable plan with a matching hash to Executing.
	Claim(ctx context.Context, id, owner, hash string) (Plan, error)
	Complete(ctx context.Context, id string, state State, executionID string, result any) error
	// Resolve settles an Unknown plan, or an Executing plan past its
	// deadline, after reconciliation.
	Resolve(ctx context.Context, id string, state State, executionID string) error
	// List returns the newest plans matching every non-empty filter field
	// (at most the filter limit), ordered oldest first.
	List(ctx context.Context, filter Filter) ([]Plan, error)
	// Abort fails an approved plan that background execution could not
	// start (policy changed, plan drift); nothing ran downstream.
	Abort(ctx context.Context, id string, result any) (Plan, error)
	// SetLarkMessage records the approval card of a plan.
	SetLarkMessage(ctx context.Context, id, messageID string) error
	// Expire moves planned and approved plans past their expiry to Expired
	// and returns the plans this call moved. Each plan is returned by exactly
	// one call, even with several replicas sharing the store.
	Expire(ctx context.Context, now time.Time) ([]Plan, error)
	// Sweep deletes plans and windows that ended more than Retention
	// before now and reports how many went. Executing and Unknown plans
	// stay until reconciled.
	Sweep(ctx context.Context, now time.Time) (int, error)
}

// Expirable reports whether a plan should become Expired at now.
func (p Plan) Expirable(now time.Time) bool {
	return (p.State == Planned || p.State == Approved) && !now.Before(p.Expires)
}

// ExpiredAt reports whether a plan that has not started running is past its
// expiry; listings show it as Expired before the sweep records it.
func (p Plan) ExpiredAt(now time.Time) bool {
	return !p.State.Claimed() && p.State != Rejected && !now.Before(p.Expires)
}

func (p Plan) serviceRequest() bool {
	return p.Requester != nil && p.Requester.AccountKind == broker.AccountKindService
}

func (p Plan) reviewerRole(r Reviewer) bool {
	return len(p.ApproverRoles) == 0 ||
		slices.ContainsFunc(r.SystemRoles, func(role string) bool { return slices.Contains(p.ApproverRoles, role) })
}

func (p Plan) serviceReviewer(r Reviewer) bool {
	return r.Subject != "" && r.Subject != p.Owner && slices.Contains(r.SystemRoles, iam.RoleApprover) && p.reviewerRole(r) &&
		ReviewerCoversScopes(r.AllowedScopes, p.ReviewScopes)
}

// Reviewable checks that reviewer may approve or reject the plan: it awaits
// review, the reviewer is not its owner and holds the approver role plus one
// of the plan's approver roles. Every entry point (HTTP console, Lark card,
// stores) applies these same rules.
func (p Plan) Reviewable(reviewer Reviewer) error {
	if p.State != Planned || !p.NeedsApproval || reviewer.Subject == "" {
		return ErrTransition
	}
	if reviewer.Subject == p.Owner {
		return ErrSelfReview
	}
	if !slices.Contains(reviewer.SystemRoles, iam.RoleApprover) || !p.reviewerRole(reviewer) ||
		!ReviewerCoversScopes(reviewer.AllowedScopes, p.ReviewScopes) {
		return ErrRole
	}
	return nil
}

// BreakGlassable checks that reviewer may force-approve the plan.
func (p Plan) BreakGlassable(reviewer Reviewer, reason string) error {
	if p.serviceRequest() || !p.VisibleTo(reviewer) || !slices.Contains(reviewer.SystemRoles, iam.RoleBreakGlass) ||
		!ReviewerCoversScopes(reviewer.AllowedScopes, p.ReviewScopes) {
		return ErrRole
	}
	if p.State != Planned || reviewer.Subject == "" || reason == "" {
		return ErrTransition
	}
	if reviewer.Subject == p.Owner {
		return ErrSelfReview
	}
	return nil
}

// Reject applies a rejection.
func (p *Plan) Reject(reviewer Reviewer) error {
	if err := p.Reviewable(reviewer); err != nil {
		return err
	}
	p.State = Rejected
	return nil
}

// Review applies an approval decision; stores call it inside their own
// transaction so the rules stay identical.
func (p *Plan) Review(reviewer Reviewer, now time.Time) error {
	if err := p.Reviewable(reviewer); err != nil {
		return err
	}
	if slices.Contains(p.ApprovedBy(), reviewer.Subject) {
		return fmt.Errorf("reviewer already approved this plan: %w", ErrTransition)
	}
	p.Approvals = append(p.Approvals, Approval{Subject: reviewer.Subject, At: now})
	if len(p.Approvals) >= max(1, p.Quorum) {
		p.State = Approved
	}
	return nil
}

// ForceApprove applies a break-glass approval.
func (p *Plan) ForceApprove(reviewer Reviewer, reason string, now time.Time) error {
	if err := p.BreakGlassable(reviewer, reason); err != nil {
		return err
	}
	p.State, p.BreakGlass, p.BreakGlassReason = Approved, true, reason
	p.Approvals = append(p.Approvals, Approval{Subject: reviewer.Subject, At: now})
	return nil
}

// Claimable checks the plan may start executing for owner with hash.
func (p Plan) Claimable(owner, hash string) error {
	if p.Owner != owner || p.Hash != hash {
		return fmt.Errorf("plan does not match the request: %w", ErrTransition)
	}
	if p.State == Approved || (p.State == Planned && !p.NeedsApproval) {
		return nil
	}
	return ErrTransition
}

// Abort fails an approved plan that never started.
func (p *Plan) Abort(result any) error {
	if p.State != Approved {
		return ErrTransition
	}
	p.State, p.Result = Failed, result
	return nil
}

// Resolvable checks that a reconciliation may settle the plan as state at
// now: Unknown plans always, Executing plans once their deadline (expiry
// plus grace) has passed, so a replica that died mid-call cannot strand a
// plan in Executing forever.
func (p Plan) Resolvable(state State, now time.Time, grace time.Duration) error {
	if state != Succeeded && state != Failed {
		return ErrTransition
	}
	switch {
	case p.State == Unknown:
		return nil
	case p.State == Executing && grace > 0 && !now.Before(p.Expires.Add(grace)):
		return nil
	}
	return ErrTransition
}

// VisibleTo reports whether reviewer may see the plan: a service account's
// plan is only shown to reviewers who could review it.
func (p Plan) VisibleTo(reviewer Reviewer) bool {
	return !p.serviceRequest() || p.serviceReviewer(reviewer)
}

// View is the plan as the review desk returns it.
func (p Plan) View() broker.PlanView {
	approvals := make([]broker.PlanApproval, 0, len(p.Approvals))
	for _, a := range p.Approvals {
		approvals = append(approvals, broker.PlanApproval{Subject: a.Subject, At: a.At})
	}
	return broker.PlanView{
		ID: p.ID, TraceID: p.TraceID, Owner: p.Owner, Tool: p.Tool, Impact: p.Impact, Args: p.Args,
		PolicyVersion: p.PolicyVersion, Created: p.Created, Expires: p.Expires, NeedsApproval: p.NeedsApproval,
		Quorum: p.Quorum, ApproverRoles: p.ApproverRoles, DryRun: p.DryRun, State: string(p.State),
		Approvals: approvals, BreakGlass: p.BreakGlass, BreakGlassReason: p.BreakGlassReason,
		ExecutionID: p.ExecutionID, Result: p.Result, Connector: p.Connector,
	}
}
