package approval

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"airlock/internal/broker"
)

// JIT access windows. A caller requests a window for itself (from the
// console or the gateway.request_access tool), choosing only values its
// GrantOptions allow; a reviewer with the break-glass or jit-approver role
// approves it (with TOTP when configured). While the window is active, the subject's write calls in
// its environment and scope skip per-call approval, and every such call is
// recorded for forensics. Revocation or expiry restores per-call approval
// at once, including for plans created inside the window.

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
	CreateGrant(ctx context.Context, g Grant) (Grant, error)
	// UpdateGrant applies a change atomically (compare-and-swap).
	UpdateGrant(ctx context.Context, id string, apply func(*Grant) error) (Grant, error)
	GetGrant(ctx context.Context, id string) (Grant, error)
	// Grants lists windows, newest first; subject "" lists all.
	Grants(ctx context.Context, subject string) ([]Grant, error)
}

var ErrGrantUnavailable = errors.New("access window missing or expired")

// JIT waives per-call approval for calls an active window covers. It runs
// right after policy, so the forced forensics obligation is enforced by
// the forensics stage and the plan gate sees the waived decision. Windows
// never lift denials or multi-person quorums.
func JIT(grants GrantStore, alwaysReviewSubjects []string) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			if call.Principal.AccountKind == broker.AccountKindService || slices.Contains(alwaysReviewSubjects, call.Principal.Subject) {
				if call.Access == broker.AccessWrite && call.Decision.Kind == broker.DecisionAllow {
					call.Decision.Kind = broker.DecisionRequireApproval
				}
				return next(ctx, call)
			}
			o := call.Decision.Obligations
			if grants == nil || call.Binding.Access != broker.AccessWrite ||
				call.Decision.Kind != broker.DecisionRequireApproval ||
				o.ApprovalQuorum > 1 {
				return next(ctx, call)
			}
			list, err := grants.Grants(ctx, call.Principal.Subject)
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
	// Clock decides whether a window is live (nil: time.Now).
	Clock Clock
	TOTP  *TOTP
	// MaxTTL caps a window (default 4 hours).
	MaxTTL time.Duration
	// Options derives what a requester may ask for from the configuration;
	// nil offers nothing, so every request is refused.
	Options func(broker.Principal) broker.GrantOptions
}

var _ broker.GrantDesk = GrantDesk{}

func (d GrantDesk) maxTTL() time.Duration {
	if d.MaxTTL > 0 {
		return d.MaxTTL
	}
	return defaultGrantMaxTTL
}

// defaultGrantMaxTTL caps an access window when GrantDesk.MaxTTL is unset.
const defaultGrantMaxTTL = 4 * time.Hour

// GrantOptions implements broker.GrantDesk.
func (d GrantDesk) GrantOptions(ctx context.Context, requester broker.Principal) (broker.GrantOptions, error) {
	var opts broker.GrantOptions
	if d.Options != nil {
		opts = d.Options(requester)
	}
	opts.Subject = requester.Subject
	if opts.MaxTTLSeconds <= 0 || opts.MaxTTLSeconds > int(d.maxTTL()/time.Second) {
		opts.MaxTTLSeconds = int(d.maxTTL() / time.Second)
	}
	lists := []*[]string{&opts.Environments, &opts.Upstreams}
	if opts.Kubernetes != nil {
		lists = append(lists, &opts.Kubernetes.Namespaces)
	}
	for _, list := range lists {
		if *list == nil {
			*list = []string{}
		}
	}
	return opts, nil
}

// namespaceName is a Kubernetes namespace name (RFC 1123 label).
var namespaceName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// RequestGrant opens a pending window for the requester. Every value must
// come from the requester's GrantOptions; the server never trusts the form.
func (d GrantDesk) RequestGrant(ctx context.Context, r broker.GrantRequest, requester broker.Principal) (string, error) {
	opts, err := d.GrantOptions(ctx, requester)
	if err != nil {
		return "", err
	}
	ttl := time.Duration(r.TTLSeconds) * time.Second
	conflict := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{broker.ErrPlanConflict}, args...)...)
	}
	switch {
	case requester.Subject == "":
		return "", conflict("the requester has no subject")
	case r.Environment == "" || strings.TrimSpace(r.Reason) == "":
		return "", conflict("environment and reason are required")
	case !slices.Contains(opts.Environments, r.Environment):
		return "", conflict("environment %q is not available to %s", r.Environment, requester.Subject)
	case len(opts.Upstreams) == 0:
		return "", conflict("no upstream with available write tools")
	case len(r.Namespaces) == 0 && len(r.Upstreams) == 0:
		return "", conflict("a window must name namespaces or upstreams")
	case len(r.Namespaces) > 0 && opts.Kubernetes == nil:
		return "", conflict("no namespace-scoped write tools: name upstreams instead")
	case ttl < time.Minute || ttl > time.Duration(opts.MaxTTLSeconds)*time.Second:
		return "", conflict("ttl must be between 60 s and %d s", opts.MaxTTLSeconds)
	}
	if len(r.Upstreams) == 0 {
		r.Upstreams = opts.Upstreams
	}
	for _, u := range r.Upstreams {
		if !slices.Contains(opts.Upstreams, u) {
			return "", conflict("upstream %q is not available to %s", u, requester.Subject)
		}
	}
	for _, ns := range r.Namespaces {
		k8s := opts.Kubernetes
		if k8s.Open && !namespaceName.MatchString(ns) {
			return "", conflict("%q is not a valid namespace name", ns)
		}
		if !k8s.Open && !slices.Contains(k8s.Namespaces, ns) {
			return "", conflict("namespace %q is not available to %s", ns, requester.Subject)
		}
	}
	now := d.Clock.Now()
	g, err := d.Store.CreateGrant(ctx, Grant{
		ID: uuid.NewV7().String(), State: GrantPending, Subject: requester.Subject, Environment: r.Environment,
		Namespaces: slices.Compact(slices.Sorted(slices.Values(r.Namespaces))),
		Upstreams:  slices.Compact(slices.Sorted(slices.Values(r.Upstreams))),
		TTLSeconds: r.TTLSeconds, Reason: r.Reason, RequestedBy: requester.Subject,
		Created: now, Expires: now.Add(pendingGrantTTL),
	})
	return g.ID, err
}

func (d GrantDesk) ApproveGrant(ctx context.Context, id string, p broker.Principal, totp string) error {
	if !slices.Contains(p.Roles, broker.RoleBreakGlass) && !slices.Contains(p.Roles, broker.RoleJITApprover) {
		return fmt.Errorf("%w: break-glass or jit-approver role required", broker.ErrReviewDenied)
	}
	check := func(g Grant, now time.Time) error {
		switch {
		case g.effective(now) != GrantPending:
			return fmt.Errorf("%w: window is not pending", broker.ErrPlanConflict)
		case p.Subject == g.RequestedBy || p.Subject == g.Subject:
			return fmt.Errorf("%w: requester and subject cannot approve their own window", broker.ErrReviewDenied)
		}
		return nil
	}
	pending, err := d.Store.GetGrant(ctx, id)
	if err != nil {
		return err
	}
	if err := check(pending, d.Clock.Now()); err != nil {
		return err
	}
	if err := d.TOTP.Verify(ctx, p.Subject, totp); err != nil {
		return err
	}
	_, err = d.Store.UpdateGrant(ctx, id, func(g *Grant) error {
		now := d.Clock.Now()
		if err := check(*g, now); err != nil {
			return err
		}
		g.State, g.ApprovedBy, g.Expires = GrantActive, p.Subject, now.Add(time.Duration(g.TTLSeconds)*time.Second)
		return nil
	})
	return err
}

func (d GrantDesk) RevokeGrant(ctx context.Context, id string, p broker.Principal) error {
	return d.end(ctx, id, p, false)
}

// WithdrawGrant lets a requester end its own window early.
func (d GrantDesk) WithdrawGrant(ctx context.Context, id string, p broker.Principal) error {
	return d.end(ctx, id, p, true)
}

func (d GrantDesk) end(ctx context.Context, id string, p broker.Principal, ownOnly bool) error {
	_, err := d.Store.UpdateGrant(ctx, id, func(g *Grant) error {
		if ownOnly && (p.Subject == "" || g.Subject != p.Subject) {
			return fmt.Errorf("%w: %w", broker.ErrPlanNotFound, ErrGrantUnavailable)
		}
		if state := g.effective(d.Clock.Now()); state != GrantPending && state != GrantActive {
			return fmt.Errorf("%w: window already ended", broker.ErrPlanConflict)
		}
		g.State, g.RevokedBy = GrantRevoked, p.Subject
		return nil
	})
	return err
}

// MyGrants lists the requester's own windows, newest first.
func (d GrantDesk) MyGrants(ctx context.Context, p broker.Principal) ([]any, error) {
	if p.Subject == "" {
		return []any{}, nil
	}
	return d.list(ctx, p.Subject)
}

func (d GrantDesk) ListGrants(ctx context.Context) ([]any, error) {
	return d.list(ctx, "")
}

func (d GrantDesk) list(ctx context.Context, subject string) ([]any, error) {
	grants, err := d.Store.Grants(ctx, subject)
	if err != nil {
		return nil, err
	}
	now := d.Clock.Now()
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
	// Clock decides expiry and stamps decisions (nil: time.Now). Memory
	// embeds grantMemory, so plans and grants share one clock.
	Clock Clock
}

func (m *grantMemory) CreateGrant(ctx context.Context, g Grant) (Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.grants == nil {
		m.grants = map[string]Grant{}
	}
	cutoff := m.Clock.Now().Add(-retention)
	for id, old := range m.grants {
		if old.Expires.Before(cutoff) {
			delete(m.grants, id)
		}
	}
	m.grants[g.ID] = g
	return g, nil
}

func (m *grantMemory) UpdateGrant(ctx context.Context, id string, apply func(*Grant) error) (Grant, error) {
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

func (m *grantMemory) GetGrant(ctx context.Context, id string) (Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[id]
	if !ok {
		return Grant{}, ErrGrantUnavailable
	}
	return g, nil
}

func (m *grantMemory) Grants(ctx context.Context, subject string) ([]Grant, error) {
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
