package approval

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"airlock/internal/broker"
)

// JIT access windows. A reviewer requests a window for a subject; a second
// reviewer with the break-glass or jit-approver role approves it (with TOTP
// when configured). While the window is active, the subject's write calls in
// its environment and scope skip per-call approval, and every such call is
// recorded for forensics. Revocation or expiry restores per-call approval
// at once, including for plans created inside the window.

// JITApproverRole may approve access windows, like BreakGlassRole.
const JITApproverRole = "jit-approver"

type GrantState string

const (
	GrantPending GrantState = "pending"
	GrantActive  GrantState = "active"
	GrantRevoked GrantState = "revoked"
	GrantExpired GrantState = "expired"
)

// pendingGrantTTL is how long a request waits for its second reviewer.
const pendingGrantTTL = 10 * time.Minute

// Grant is one access window.
type Grant struct {
	ID          string     `json:"id"`
	State       GrantState `json:"state"`
	Subject     string     `json:"subject"`
	Environment string     `json:"environment"`
	Namespaces  []string   `json:"namespaces,omitempty"`
	Upstreams   []string   `json:"upstreams,omitempty"`
	TTLSeconds  int        `json:"ttlSeconds"`
	Reason      string     `json:"reason"`
	RequestedBy string     `json:"requestedBy"`
	ApprovedBy  string     `json:"approvedBy,omitempty"`
	RevokedBy   string     `json:"revokedBy,omitempty"`
	Created     time.Time  `json:"created"`
	// Expires is the request deadline while pending, the window end once active.
	Expires time.Time `json:"expires"`
}

// effective reports the state at now (expiry is not stored eagerly).
func (g Grant) effective(now time.Time) GrantState {
	if (g.State == GrantPending || g.State == GrantActive) && !now.Before(g.Expires) {
		return GrantExpired
	}
	return g.State
}

// Covers reports whether an active grant waives approval for call.
func (g Grant) Covers(call *broker.Call, now time.Time) bool {
	if g.effective(now) != GrantActive || g.Subject != call.Principal.Subject || g.Environment != call.Environment() {
		return false
	}
	if len(g.Namespaces) > 0 && !slices.Contains(g.Namespaces, callNamespace(call)) {
		return false
	}
	return len(g.Upstreams) == 0 || slices.Contains(g.Upstreams, callUpstream(call))
}

// callNamespace is the namespace the canonicalizer resolved for the call.
func callNamespace(call *broker.Call) string {
	for _, kind := range []string{"k8s", "k8s_manifest"} {
		if facts, ok := call.Facts[kind].(map[string]any); ok {
			if ns, ok := facts["namespace"].(string); ok && ns != "" {
				return ns
			}
		}
	}
	return ""
}

// callUpstream is the server the call goes to (the route target if routed).
func callUpstream(call *broker.Call) string {
	if route, ok := call.Facts["route"].(map[string]any); ok {
		if server, ok := route["upstream"].(string); ok && server != "" {
			return server
		}
	}
	return call.Binding.Connector
}

// GrantStore keeps access windows; it is shared by replicas when the plan
// store is.
type GrantStore interface {
	CreateGrant(Grant) (Grant, error)
	// UpdateGrant applies a change atomically (compare-and-swap).
	UpdateGrant(id string, apply func(*Grant) error) (Grant, error)
	GetGrant(id string) (Grant, error)
	// Grants lists windows, newest first; subject "" lists all.
	Grants(subject string) ([]Grant, error)
}

var ErrGrantUnavailable = errors.New("access window missing or expired")

// JIT waives per-call approval for calls an active window covers. It runs
// right after policy, so the forced forensics obligation is enforced by
// the forensics stage and the plan gate sees the waived decision. Windows
// never lift denials or multi-person quorums.
func JIT(grants GrantStore) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			o := call.Decision.Obligations
			if grants == nil || call.Binding.Risk != broker.RiskWrite || call.Decision.Kind != broker.DecisionRequireApproval || o.ApprovalQuorum > 1 {
				return next(ctx, call)
			}
			list, err := grants.Grants(call.Principal.Subject)
			if err != nil {
				return next(ctx, call) // no window known: per-call approval stays
			}
			now := time.Now()
			for _, g := range list {
				if g.Covers(call, now) {
					call.Decision.Kind = broker.DecisionAllow
					call.Decision.Obligations.ApprovalQuorum, call.Decision.Obligations.ApproverRoles = 0, nil
					call.Decision.Obligations.RecordForensics = true
					call.JITGrant = g.ID
					break
				}
			}
			return next(ctx, call)
		}
	}
}

// GrantDesk implements broker.GrantDesk.
type GrantDesk struct {
	Store GrantStore
	TOTP  *TOTP
	// MaxTTL caps a window (default 4 hours).
	MaxTTL time.Duration
}

var _ broker.GrantDesk = GrantDesk{}

func (d GrantDesk) maxTTL() time.Duration {
	if d.MaxTTL > 0 {
		return d.MaxTTL
	}
	return 4 * time.Hour
}

func (d GrantDesk) RequestGrant(_ context.Context, r broker.GrantRequest, requester broker.Principal) (string, error) {
	ttl := time.Duration(r.TTLSeconds) * time.Second
	switch {
	case r.Subject == "" || r.Environment == "" || strings.TrimSpace(r.Reason) == "":
		return "", fmt.Errorf("%w: subject, environment and reason are required", broker.ErrPlanConflict)
	case len(r.Namespaces) == 0 && len(r.Upstreams) == 0:
		return "", fmt.Errorf("%w: a window must name namespaces or servers", broker.ErrPlanConflict)
	case ttl < time.Minute || ttl > d.maxTTL():
		return "", fmt.Errorf("%w: ttl must be between 60 s and %s", broker.ErrPlanConflict, d.maxTTL())
	}
	now := time.Now()
	g, err := d.Store.CreateGrant(Grant{
		ID: uuid.NewV7().String(), State: GrantPending, Subject: r.Subject, Environment: r.Environment,
		Namespaces: slices.Compact(slices.Sorted(slices.Values(r.Namespaces))), Upstreams: slices.Compact(slices.Sorted(slices.Values(r.Upstreams))),
		TTLSeconds: r.TTLSeconds, Reason: r.Reason, RequestedBy: requester.Subject, Created: now, Expires: now.Add(pendingGrantTTL),
	})
	return g.ID, err
}

func (d GrantDesk) ApproveGrant(ctx context.Context, id string, p broker.Principal, totp string) error {
	if !slices.Contains(p.Roles, BreakGlassRole) && !slices.Contains(p.Roles, JITApproverRole) {
		return fmt.Errorf("%w: break-glass or jit-approver role required", broker.ErrReviewDenied)
	}
	if err := d.TOTP.Verify(ctx, p.Subject, totp); err != nil {
		return err
	}
	_, err := d.Store.UpdateGrant(id, func(g *Grant) error {
		now := time.Now()
		switch {
		case g.effective(now) != GrantPending:
			return fmt.Errorf("%w: window is not pending", broker.ErrPlanConflict)
		case p.Subject == g.RequestedBy || p.Subject == g.Subject:
			return fmt.Errorf("%w: requester and subject cannot approve their own window", broker.ErrReviewDenied)
		}
		g.State, g.ApprovedBy, g.Expires = GrantActive, p.Subject, now.Add(time.Duration(g.TTLSeconds)*time.Second)
		return nil
	})
	return err
}

func (d GrantDesk) RevokeGrant(_ context.Context, id string, p broker.Principal) error {
	_, err := d.Store.UpdateGrant(id, func(g *Grant) error {
		if state := g.effective(time.Now()); state != GrantPending && state != GrantActive {
			return fmt.Errorf("%w: window already ended", broker.ErrPlanConflict)
		}
		g.State, g.RevokedBy = GrantRevoked, p.Subject
		return nil
	})
	return err
}

func (d GrantDesk) ListGrants(context.Context) ([]any, error) {
	grants, err := d.Store.Grants("")
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := make([]any, 0, len(grants))
	for _, g := range grants {
		g.State = g.effective(now)
		out = append(out, g)
	}
	return out, nil
}

// grantMemory is the in-memory GrantStore used by Memory.
type grantMemory struct {
	mu     sync.Mutex
	grants map[string]Grant
}

func (m *grantMemory) CreateGrant(g Grant) (Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.grants == nil {
		m.grants = map[string]Grant{}
	}
	cutoff := time.Now().Add(-24 * time.Hour)
	for id, old := range m.grants {
		if old.Expires.Before(cutoff) {
			delete(m.grants, id)
		}
	}
	m.grants[g.ID] = g
	return g, nil
}

func (m *grantMemory) UpdateGrant(id string, apply func(*Grant) error) (Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[id]
	if !ok {
		return Grant{}, fmt.Errorf("%w: %w", broker.ErrPlanNotFound, ErrGrantUnavailable)
	}
	if err := apply(&g); err != nil {
		return Grant{}, err
	}
	m.grants[id] = g
	return g, nil
}

func (m *grantMemory) GetGrant(id string) (Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[id]
	if !ok {
		return Grant{}, ErrGrantUnavailable
	}
	return g, nil
}

func (m *grantMemory) Grants(subject string) ([]Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Grant
	for _, g := range m.grants {
		if subject == "" || g.Subject == subject {
			out = append(out, g)
		}
	}
	slices.SortFunc(out, func(a, b Grant) int { return b.Created.Compare(a.Created) })
	return out, nil
}
