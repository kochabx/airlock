package plans

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

// GrantState is an access window's lifecycle state.
type GrantState string

const (
	GrantPending GrantState = "pending"
	GrantActive  GrantState = "active"
	GrantRevoked GrantState = "revoked"
	GrantExpired GrantState = "expired"
)

// Grant is one just-in-time access window.
type Grant struct {
	ID          string              `json:"id"`
	State       GrantState          `json:"state"`
	Subject     string              `json:"subject"`
	Environment string              `json:"environment"`
	Scopes      map[string][]string `json:"scopes,omitempty"`
	Upstreams   []string            `json:"upstreams,omitempty"`
	TTLSeconds  int                 `json:"ttlSeconds"`
	Reason      string              `json:"reason"`
	RequestedBy string              `json:"requestedBy"`
	ApprovedBy  string              `json:"approvedBy,omitempty"`
	RevokedBy   string              `json:"revokedBy,omitempty"`
	Created     time.Time           `json:"created"`
	// Expires is the request deadline while pending, the window end once active.
	Expires time.Time `json:"expires"`
}

// Effective reports the state at now (expiry is not stored eagerly).
func (g Grant) Effective(now time.Time) GrantState {
	if (g.State == GrantPending || g.State == GrantActive) && !now.Before(g.Expires) {
		return GrantExpired
	}
	return g.State
}

// Live reports whether the window still matters at now (pending or active).
func (g Grant) Live(now time.Time) bool {
	s := g.Effective(now)
	return s == GrantPending || s == GrantActive
}

// Covers reports whether an active grant waives approval for call.
func (g Grant) Covers(call *broker.Call, now time.Time) bool {
	if g.Effective(now) != GrantActive || g.Subject != call.Principal.Subject || g.Environment != call.Environment() {
		return false
	}
	for key, allowed := range g.Scopes {
		if len(allowed) == 0 {
			continue
		}
		vals := callScopeValues(call, key)
		if len(vals) == 0 {
			return false
		}
		for _, v := range vals {
			if !slices.Contains(allowed, v) {
				return false
			}
		}
	}
	return len(g.Upstreams) == 0 || slices.Contains(g.Upstreams, callUpstream(call))
}

func callScopeValues(call *broker.Call, key string) []string {
	if key == "namespace" {
		if facts, ok := call.Facts["k8s"].(map[string]any); ok {
			if ns, ok := facts["namespace"].(string); ok && ns != "" {
				return []string{ns}
			}
		}
		if facts, ok := call.Facts["k8s_manifest"].(map[string]any); ok {
			if nss, ok := facts["namespaces"].([]string); ok && len(nss) > 0 {
				return nss
			}
			if ns, ok := facts["namespace"].(string); ok && ns != "" {
				return []string{ns}
			}
		}
	}
	arg := key
	if call.Binding.Scope == key && call.Binding.ScopeArg != "" {
		arg = call.Binding.ScopeArg
	}
	if v, ok := call.Args[arg].(string); ok && v != "" {
		return []string{v}
	}
	return nil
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
	// Grants lists windows, live ones first, then newest first; subject ""
	// lists all.
	Grants(ctx context.Context, subject string) ([]Grant, error)
}

// SortGrants orders live windows before history, newest first within each,
// so a long history never hides a current window.
func SortGrants(grants []Grant, now time.Time) {
	slices.SortStableFunc(grants, func(a, b Grant) int {
		if la, lb := a.Live(now), b.Live(now); la != lb {
			if la {
				return -1
			}
			return 1
		}
		return b.Created.Compare(a.Created)
	})
}

var ErrGrantUnavailable = errors.New("access window missing or expired")

// ExecutingGrace is how long past its expiry a plan may stay Executing
// before an operator can settle it by reconciliation.
const ExecutingGrace = 15 * time.Minute

// View is the window as the desk returns it, with its state at now.
func (g Grant) View(now time.Time) broker.GrantView {
	return broker.GrantView{
		ID: g.ID, State: string(g.Effective(now)), Subject: g.Subject, Environment: g.Environment,
		Scopes: g.Scopes, Upstreams: g.Upstreams, TTLSeconds: g.TTLSeconds, Reason: g.Reason,
		RequestedBy: g.RequestedBy, ApprovedBy: g.ApprovedBy, RevokedBy: g.RevokedBy,
		Created: g.Created, Expires: g.Expires,
	}
}
