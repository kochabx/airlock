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
	if g.Effective(now) != GrantActive || g.Subject != call.Principal.Subject {
		return false
	}
	bounded := len(g.Upstreams) > 0
	for key, allowed := range g.Scopes {
		if len(allowed) == 0 {
			continue
		}
		bounded = true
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
	return bounded && (len(g.Upstreams) == 0 || slices.Contains(g.Upstreams, CallUpstream(call)))
}

// CallScopeValues returns all canonical targets of the binding's declared scope.
func CallScopeValues(call *broker.Call) []string {
	return callScopeValues(call, call.Binding.Scope)
}

func callScopeValues(call *broker.Call, key string) []string {
	if !broker.IsScoped(key) {
		return nil
	}
	if key == "namespace" {
		var targets []string
		for _, fact := range []string{"k8s", "k8s_manifest"} {
			facts, _ := call.Facts[fact].(map[string]any)
			targets = append(targets, scopeStrings(facts["namespace"])...)
			targets = append(targets, scopeStrings(facts["namespaces"])...)
		}
		if len(targets) > 0 {
			return targets
		}
	}
	arg := key
	if call.Binding.Scope == key && call.Binding.ScopeArg != "" {
		arg = call.Binding.ScopeArg
	}
	return scopeStrings(call.Args[arg])
}

func scopeStrings(value any) []string {
	switch v := value.(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []string:
		return slices.DeleteFunc(slices.Clone(v), func(s string) bool { return s == "" })
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// CallUpstream is the server the call goes to (the route target if routed).
func CallUpstream(call *broker.Call) string {
	if route, ok := call.Facts["route"].(map[string]any); ok {
		if server, ok := route["upstream"].(string); ok && server != "" {
			return server
		}
	}
	return call.Binding.Connector
}

// ReviewerCoversScopes checks that a review does not authorize values outside
// the reviewer's own limits. A restricted dimension must have known targets.
func ReviewerCoversScopes(allowed, targets map[string][]string) bool {
	for key, values := range allowed {
		if len(values) == 0 || slices.Contains(values, "*") {
			continue
		}
		if len(targets[key]) == 0 {
			return false
		}
		for _, value := range targets[key] {
			if !slices.Contains(values, value) {
				return false
			}
		}
	}
	return true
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

// ActiveGrantStore supports a bounded hot-path query for active access windows.
type ActiveGrantStore interface {
	ActiveGrants(ctx context.Context, subject string, now time.Time) ([]Grant, error)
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
		ID: g.ID, State: string(g.Effective(now)), Subject: g.Subject,
		Scopes: g.Scopes, Upstreams: g.Upstreams, TTLSeconds: g.TTLSeconds, Reason: g.Reason,
		RequestedBy: g.RequestedBy, ApprovedBy: g.ApprovedBy, RevokedBy: g.RevokedBy,
		Created: g.Created, Expires: g.Expires,
	}
}
