package memstore

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/plans"
)

type PlanStore struct {
	mu    sync.Mutex
	plans map[string]plans.Plan
	grantMemory
}

func NewPlanStore() *PlanStore { return &PlanStore{plans: make(map[string]plans.Plan)} }

func (m *PlanStore) Create(ctx context.Context, plan plans.Plan) (plans.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.Clock.Now()
	if len(m.plans) >= capacity {
		m.sweep(now)
	}
	if len(m.plans) >= capacity {
		return plans.Plan{}, errors.New("plan capacity reached")
	}
	plan.ID, plan.State, plan.Created = uuid.NewV7().String(), plans.Planned, now
	m.plans[plan.ID] = clonePlan(plan)
	return clonePlan(plan), nil
}

func (m *PlanStore) Get(ctx context.Context, id string) (plans.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.active(id)
	if err != nil {
		return plans.Plan{}, err
	}
	return clonePlan(p), nil
}

// Inspect returns any stored plan for read-only review, including rejected and
// expired plans that List still surfaces until sweep removes them.
func (m *PlanStore) Inspect(ctx context.Context, id string) (plans.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	plan, ok := m.plans[id]
	if !ok {
		return plans.Plan{}, plans.ErrUnavailable
	}
	if plan.ExpiredAt(m.Clock.Now()) {
		plan.State = plans.Expired
	}
	return clonePlan(plan), nil
}

// active returns a live plan. Expiry applies only before execution starts.
func (m *PlanStore) active(id string) (plans.Plan, error) {
	plan, ok := m.plans[id]
	if !ok {
		return plans.Plan{}, plans.ErrUnavailable
	}
	// An expired plan is unavailable at once; the expiry sweep (Expire)
	// records the transition, so it is reported exactly once.
	if !plan.State.Claimed() && !m.Clock.Now().Before(plan.Expires) {
		return plans.Plan{}, plans.ErrUnavailable
	}
	return plan, nil
}

func (m *PlanStore) Expire(ctx context.Context, now time.Time) ([]plans.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []plans.Plan
	for id, plan := range m.plans {
		if plan.Expirable(now) {
			plan.State = plans.Expired
			m.plans[id] = plan
			out = append(out, clonePlan(plan))
		}
	}
	slices.SortFunc(out, func(a, b plans.Plan) int { return a.Created.Compare(b.Created) })
	return out, nil
}

func (m *PlanStore) update(id string, apply func(*plans.Plan) error) (plans.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	plan, err := m.active(id)
	if err != nil {
		return plans.Plan{}, err
	}
	plan = clonePlan(plan)
	if err := apply(&plan); err != nil {
		return plans.Plan{}, err
	}
	m.plans[id] = plan
	return clonePlan(plan), nil
}

func (m *PlanStore) Approve(ctx context.Context, id string, reviewer plans.Reviewer) (plans.Plan, error) {
	return m.update(id, func(p *plans.Plan) error { return p.Review(reviewer, m.Clock.Now()) })
}

func (m *PlanStore) Reject(ctx context.Context, id string, reviewer plans.Reviewer) error {
	_, err := m.update(id, func(p *plans.Plan) error { return p.Reject(reviewer) })
	return err
}

func (m *PlanStore) BreakGlass(ctx context.Context, id string, reviewer plans.Reviewer, reason string) (plans.Plan, error) {
	return m.update(id, func(p *plans.Plan) error { return p.ForceApprove(reviewer, reason, m.Clock.Now()) })
}

func (m *PlanStore) Claim(ctx context.Context, id, owner, hash string) (plans.Plan, error) {
	return m.update(id, func(p *plans.Plan) error {
		if err := p.Claimable(owner, hash); err != nil {
			return err
		}
		p.State = plans.Executing
		return nil
	})
}

func (m *PlanStore) Complete(ctx context.Context, id string, state plans.State, executionID string, result any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	plan, ok := m.plans[id]
	if !ok || plan.State != plans.Executing || !state.Final() {
		return plans.ErrTransition
	}
	plan.State, plan.ExecutionID, plan.Result = state, executionID, result
	m.plans[id] = plan
	return nil
}

func (m *PlanStore) Abort(ctx context.Context, id string, result any) (plans.Plan, error) {
	return m.update(id, func(p *plans.Plan) error { return p.Abort(result) })
}

func (m *PlanStore) SetLarkMessage(ctx context.Context, id, messageID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	plan, ok := m.plans[id]
	if !ok {
		return plans.ErrUnavailable
	}
	plan.LarkMessageID = messageID
	m.plans[id] = plan
	return nil
}

func (m *PlanStore) Resolve(ctx context.Context, id string, state plans.State, executionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	plan, ok := m.plans[id]
	if !ok {
		return plans.ErrTransition
	}
	if err := plan.Resolvable(state, m.Clock.Now(), plans.ExecutingGrace); err != nil {
		return err
	}
	plan.State = state
	if executionID != "" {
		plan.ExecutionID = executionID
	}
	m.plans[id] = plan
	return nil
}

func (m *PlanStore) List(ctx context.Context, filter plans.Filter) ([]plans.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []plans.Plan
	now := m.Clock.Now()
	for _, p := range m.plans {
		if p.ExpiredAt(now) {
			p.State = plans.Expired // the sweep records the transition later
		}
		if filter.Match(p) {
			out = append(out, clonePlan(p))
		}
	}
	slices.SortFunc(out, func(a, b plans.Plan) int { return a.Created.Compare(b.Created) })
	if len(out) > filter.Cap() {
		out = out[len(out)-filter.Cap():]
	}
	return out, nil
}

func clonePlan(p plans.Plan) plans.Plan {
	p.Args = maps.Clone(p.Args)
	p.ApproverRoles = slices.Clone(p.ApproverRoles)
	p.Approvals = slices.Clone(p.Approvals)
	if p.ReviewScopes != nil {
		scopes := make(map[string][]string, len(p.ReviewScopes))
		for k, v := range p.ReviewScopes {
			scopes[k] = slices.Clone(v)
		}
		p.ReviewScopes = scopes
	}
	if p.Requester != nil {
		req := *p.Requester
		req.Roles = slices.Clone(req.Roles)
		p.Requester = &req
	}
	return p
}

type grantMemory struct {
	mu     sync.Mutex
	grants map[string]plans.Grant
	// Clock decides expiry and stamps decisions (nil: time.Now). PlanStore
	// embeds grantMemory, so plans and grants share one clock.
	Clock plans.Clock
}

func (m *grantMemory) CreateGrant(ctx context.Context, g plans.Grant) (plans.Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.grants == nil {
		m.grants = map[string]plans.Grant{}
	}
	cutoff := m.Clock.Now().Add(-plans.Retention)
	for id, old := range m.grants {
		if old.Expires.Before(cutoff) {
			delete(m.grants, id)
		}
	}
	if len(m.grants) >= capacity {
		if _, exists := m.grants[g.ID]; !exists {
			return plans.Grant{}, errors.New("grant store capacity reached")
		}
	}
	m.grants[g.ID] = cloneGrant(g)
	return cloneGrant(g), nil
}

func (m *grantMemory) UpdateGrant(ctx context.Context, id string, apply func(*plans.Grant) error) (plans.Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[id]
	if !ok {
		return plans.Grant{}, fmt.Errorf("%w: %w", broker.ErrPlanNotFound, plans.ErrGrantUnavailable)
	}
	g = cloneGrant(g)
	if err := apply(&g); err != nil {
		return plans.Grant{}, err
	}
	m.grants[id] = cloneGrant(g)
	return cloneGrant(g), nil
}

func (m *grantMemory) GetGrant(ctx context.Context, id string) (plans.Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[id]
	if !ok {
		return plans.Grant{}, plans.ErrGrantUnavailable
	}
	return cloneGrant(g), nil
}

func (m *grantMemory) Grants(ctx context.Context, subject string) ([]plans.Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []plans.Grant
	for _, g := range m.grants {
		if subject == "" || g.Subject == subject {
			out = append(out, cloneGrant(g))
		}
	}
	slices.SortFunc(out, func(a, b plans.Grant) int { return b.Created.Compare(a.Created) })
	return out, nil
}

const (
	capacity = 4096
)

// Sweep removes plans that ended more than plans.Retention ago and plans
// that expired before they started.
func (m *PlanStore) Sweep(_ context.Context, now time.Time) (int, error) {
	m.mu.Lock()
	n := m.sweep(now)
	m.mu.Unlock()
	return n + m.grantMemory.sweep(now), nil
}

func (m *PlanStore) sweep(now time.Time) int {
	n := 0
	for id, p := range m.plans {
		if (now.After(p.Expires) && !p.State.Claimed()) ||
			((p.State == plans.Succeeded || p.State == plans.Failed) && now.Sub(p.Expires) > plans.Retention) {
			delete(m.plans, id)
			n++
		}
	}
	return n
}

func (m *grantMemory) sweep(now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, g := range m.grants {
		if g.Expires.Before(now.Add(-plans.Retention)) {
			delete(m.grants, id)
			n++
		}
	}
	return n
}

func cloneGrant(g plans.Grant) plans.Grant {
	g.Upstreams = slices.Clone(g.Upstreams)
	if g.Scopes != nil {
		scopes := make(map[string][]string, len(g.Scopes))
		for key, values := range g.Scopes {
			scopes[key] = slices.Clone(values)
		}
		g.Scopes = scopes
	}
	return g
}
