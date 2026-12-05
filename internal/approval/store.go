// Package approval implements the two-phase plan/approve/execute state machine.
package approval

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"airlock/internal/broker"
)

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

// Claimed reports whether execution has started.
func (s State) Claimed() bool {
	return s == Executing || s == Succeeded || s == Failed || s == Unknown
}

// Reviewer is an authenticated approver.
type Reviewer struct {
	Subject     string
	Roles       []string
	AllowedEnvs []string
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
	Environment      string `json:",omitzero"`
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
	State         State
	Owner         string
	Tool          string
	WithRequester bool
	Limit         int // default 100, at most 200
}

func (f Filter) match(p Plan) bool {
	return (f.State == "" || p.State == f.State) && (f.Owner == "" || p.Owner == f.Owner) &&
		(f.Tool == "" || p.Tool == f.Tool) && (!f.WithRequester || p.Requester != nil)
}

func (f Filter) limit() int {
	switch {
	case f.Limit <= 0:
		return 100
	case f.Limit > 200:
		return 200
	}
	return f.Limit
}

type Store interface {
	Create(ctx context.Context, plan Plan) (Plan, error)
	Get(ctx context.Context, id string) (Plan, error)
	// Approve records one approval; the plan becomes Approved at its quorum.
	Approve(ctx context.Context, id string, reviewer Reviewer) (Plan, error)
	Reject(ctx context.Context, id string, reviewer Reviewer) error
	// BreakGlass approves an emergency plan without quorum and flags it for review.
	BreakGlass(ctx context.Context, id string, reviewer Reviewer, reason string) (Plan, error)
	// Claim atomically moves an executable plan with a matching hash to Executing.
	Claim(ctx context.Context, id, owner, hash string) (Plan, error)
	Complete(ctx context.Context, id string, state State, executionID string, result any) error
	// Resolve settles an Unknown plan after reconciliation.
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
}

// expirable reports whether a plan should become Expired at now.
func expirable(p Plan, now time.Time) bool {
	return (p.State == Planned || p.State == Approved) && !now.Before(p.Expires)
}

func (p Plan) serviceRequest() bool {
	return p.Requester != nil && p.Requester.AccountKind == broker.AccountKindService
}

func (p Plan) reviewerRole(r Reviewer) bool {
	return len(p.ApproverRoles) == 0 ||
		slices.ContainsFunc(r.Roles, func(role string) bool { return slices.Contains(p.ApproverRoles, role) })
}

func (p Plan) serviceReviewer(r Reviewer) bool {
	return r.Subject != "" && r.Subject != p.Owner && slices.Contains(r.Roles, broker.RoleApprover) && p.reviewerRole(r) &&
		(len(r.AllowedEnvs) == 0 || slices.ContainsFunc(r.AllowedEnvs, func(env string) bool {
			return strings.EqualFold(env, p.Environment)
		}))
}

// review applies an approval decision to a plan in memory; stores call it
// inside their own transaction so the rules stay identical.
func review(plan *Plan, reviewer Reviewer, now time.Time) error {
	if plan.State != Planned || !plan.NeedsApproval || reviewer.Subject == "" {
		return ErrTransition
	}
	if reviewer.Subject == plan.Owner {
		return ErrSelfReview
	}
	if !plan.reviewerRole(reviewer) || plan.serviceRequest() && !plan.serviceReviewer(reviewer) {
		return ErrRole
	}
	if slices.Contains(plan.ApprovedBy(), reviewer.Subject) {
		return errors.New("reviewer already approved this plan")
	}
	plan.Approvals = append(plan.Approvals, Approval{Subject: reviewer.Subject, At: now})
	if len(plan.Approvals) >= max(1, plan.Quorum) {
		plan.State = Approved
	}
	return nil
}

func breakGlass(plan *Plan, reviewer Reviewer, reason string, now time.Time) error {
	if plan.serviceRequest() {
		return ErrRole
	}
	if plan.State != Planned || reviewer.Subject == "" || reason == "" {
		return ErrTransition
	}
	if reviewer.Subject == plan.Owner {
		return ErrSelfReview
	}
	plan.State, plan.BreakGlass, plan.BreakGlassReason = Approved, true, reason
	plan.Approvals = append(plan.Approvals, Approval{Subject: reviewer.Subject, At: now})
	return nil
}

// expiredAt reports whether a plan that has not started running is past its
// expiry; listings show it as Expired before the sweep records it.
func expiredAt(p Plan, now time.Time) bool {
	return !p.State.Claimed() && p.State != Rejected && !now.Before(p.Expires)
}

func claimable(plan Plan, owner, hash string) error {
	if plan.Owner != owner || plan.Hash != hash {
		return errors.New("plan does not match the request")
	}
	if plan.State == Approved || (plan.State == Planned && !plan.NeedsApproval) {
		return nil
	}
	return ErrTransition
}

func abort(p *Plan, result any) error {
	if p.State != Approved {
		return ErrTransition
	}
	p.State, p.Result = Failed, result
	return nil
}

func finalState(state State) bool { return state == Succeeded || state == Failed || state == Unknown }

const (
	capacity  = 4096
	retention = 24 * time.Hour // finished plans and grants outlive their expiry this long
	// queryTimeout bounds one SQL statement; sweepTimeout a bulk cleanup.
	queryTimeout = 5 * time.Second
	sweepTimeout = 10 * time.Second
)

type Memory struct {
	mu    sync.Mutex
	plans map[string]Plan
	grantMemory
}

func NewMemory() *Memory { return &Memory{plans: make(map[string]Plan)} }

func (m *Memory) Create(ctx context.Context, plan Plan) (Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.Clock.Now()
	for id, p := range m.plans {
		// Unstarted plans go once expired; finished ones are kept a day for
		// plan_status and review, like the SQL store. Executing and Unknown
		// plans stay until reconciled.
		if (now.After(p.Expires) && !p.State.Claimed()) ||
			((p.State == Succeeded || p.State == Failed) && now.Sub(p.Expires) > retention) {
			delete(m.plans, id)
		}
	}
	if len(m.plans) >= capacity {
		return Plan{}, errors.New("plan capacity reached")
	}
	plan.ID, plan.State, plan.Created = uuid.NewV7().String(), Planned, now
	m.plans[plan.ID] = plan
	return plan, nil
}

func (m *Memory) Get(ctx context.Context, id string) (Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active(id)
}

// active returns a live plan. Expiry applies only before execution starts.
func (m *Memory) active(id string) (Plan, error) {
	plan, ok := m.plans[id]
	if !ok {
		return Plan{}, ErrUnavailable
	}
	// An expired plan is unavailable at once; the expiry sweep (Expire)
	// records the transition, so it is reported exactly once.
	if !plan.State.Claimed() && !m.Clock.Now().Before(plan.Expires) {
		return Plan{}, ErrUnavailable
	}
	return plan, nil
}

func (m *Memory) Expire(ctx context.Context, now time.Time) ([]Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Plan
	for id, plan := range m.plans {
		if expirable(plan, now) {
			plan.State = Expired
			m.plans[id] = plan
			out = append(out, plan)
		}
	}
	slices.SortFunc(out, func(a, b Plan) int { return a.Created.Compare(b.Created) })
	return out, nil
}

func (m *Memory) update(id string, apply func(*Plan) error) (Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	plan, err := m.active(id)
	if err != nil {
		return Plan{}, err
	}
	if err := apply(&plan); err != nil {
		return Plan{}, err
	}
	m.plans[id] = plan
	return plan, nil
}

func (m *Memory) Approve(ctx context.Context, id string, reviewer Reviewer) (Plan, error) {
	return m.update(id, func(p *Plan) error { return review(p, reviewer, m.Clock.Now()) })
}

func (m *Memory) Reject(ctx context.Context, id string, reviewer Reviewer) error {
	_, err := m.update(id, func(p *Plan) error {
		if p.State != Planned || !p.NeedsApproval || reviewer.Subject == "" {
			return ErrTransition
		}
		if reviewer.Subject == p.Owner {
			return ErrSelfReview
		}
		if p.serviceRequest() && !p.serviceReviewer(reviewer) {
			return ErrRole
		}
		p.State = Rejected
		return nil
	})
	return err
}

func (m *Memory) BreakGlass(ctx context.Context, id string, reviewer Reviewer, reason string) (Plan, error) {
	return m.update(id, func(p *Plan) error { return breakGlass(p, reviewer, reason, m.Clock.Now()) })
}

func (m *Memory) Claim(ctx context.Context, id, owner, hash string) (Plan, error) {
	return m.update(id, func(p *Plan) error {
		if err := claimable(*p, owner, hash); err != nil {
			return err
		}
		p.State = Executing
		return nil
	})
}

func (m *Memory) Complete(ctx context.Context, id string, state State, executionID string, result any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	plan, ok := m.plans[id]
	if !ok || plan.State != Executing || !finalState(state) {
		return ErrTransition
	}
	plan.State, plan.ExecutionID, plan.Result = state, executionID, result
	m.plans[id] = plan
	return nil
}

func (m *Memory) Abort(ctx context.Context, id string, result any) (Plan, error) {
	return m.update(id, func(p *Plan) error { return abort(p, result) })
}

func (m *Memory) SetLarkMessage(ctx context.Context, id, messageID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	plan, ok := m.plans[id]
	if !ok {
		return ErrUnavailable
	}
	plan.LarkMessageID = messageID
	m.plans[id] = plan
	return nil
}

func (m *Memory) Resolve(ctx context.Context, id string, state State, executionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	plan, ok := m.plans[id]
	if !ok || plan.State != Unknown || (state != Succeeded && state != Failed) {
		return ErrTransition
	}
	plan.State = state
	if executionID != "" {
		plan.ExecutionID = executionID
	}
	m.plans[id] = plan
	return nil
}

func (m *Memory) List(ctx context.Context, filter Filter) ([]Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Plan
	now := m.Clock.Now()
	for _, p := range m.plans {
		if expiredAt(p, now) {
			p.State = Expired // the sweep records the transition later
		}
		if filter.match(p) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b Plan) int { return a.Created.Compare(b.Created) })
	if len(out) > filter.limit() {
		out = out[len(out)-filter.limit():]
	}
	return out, nil
}
