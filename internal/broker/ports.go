package broker

import (
	"context"
	"errors"
	"slices"
	"time"
)

type AuthN interface {
	Authenticate(ctx context.Context, rawToken string, metadata map[string]string) (Principal, error)
}

type CapabilityStore interface {
	Resolve(ctx context.Context, principal Principal, kind, name string) (BindingMeta, error)
	ListVisible(ctx context.Context, principal Principal, kind string) ([]BindingMeta, error)
}

// CapabilityCatalog is a capability store that can also enumerate every
// binding regardless of caller, for registration with a protocol server.
type CapabilityCatalog interface {
	CapabilityStore
	All(kind string) []BindingMeta
}

// Visible reports whether a principal may see and call a binding. Empty role
// or tenant lists place no restriction on that dimension.
func Visible(meta BindingMeta, principal Principal) bool {
	if principal.AccountKind == AccountKindService && len(meta.Roles) == 0 {
		return false
	}
	if len(meta.Roles) > 0 {
		match := false
		for _, want := range meta.Roles {
			for _, have := range principal.Roles {
				match = match || want == have
			}
		}
		if !match {
			return false
		}
	}
	if len(meta.Tenants) == 0 {
		return true
	}
	return slices.Contains(meta.Tenants, principal.Tenant)
}

type Canonicalizer interface {
	Canonicalize(ctx context.Context, call *Call, binding BindingMeta) (map[string]any, error)
}

type PolicyEngine interface {
	Evaluate(ctx context.Context, call *Call) (Decision, error)
}

// Completion records how an executed plan ended.
type Completion struct {
	ExecutionID string
	State       string
	Data        any
}

type ApprovalEngine interface {
	CreatePlan(ctx context.Context, call *Call, dryRunDiff string) (planID string, err error)
	ClaimAndVerify(ctx context.Context, planID string, call *Call, currentPolicyVersion string) error
	Complete(ctx context.Context, planID string, completion Completion) error
}

// SecretLease is a short-lived credential bundle injected into one connector call.
type SecretLease struct {
	Ref     string
	Values  map[string]string
	Expires time.Time
}

type SecretBroker interface {
	Acquire(ctx context.Context, principal Principal, targetRef string) (SecretLease, error)
}

// Connector serves read capabilities.
type Connector interface {
	Invoke(ctx context.Context, call *Call, lease SecretLease) (*Result, error)
}

// Executable connectors run authorized write plans.
type Executable interface {
	Execute(ctx context.Context, call *Call, lease SecretLease) (*Result, error)
}

// DryRunner connectors can preview a write without applying it. The preview
// is shown to approvers when policy demands dryRunFirst.
type DryRunner interface {
	DryRun(ctx context.Context, call *Call, lease SecretLease) (string, error)
}

// StatusChecker connectors can report the final state ("succeeded",
// "failed" or "running") of an execution whose outcome was unknown.
type StatusChecker interface {
	Status(ctx context.Context, executionID string) (string, error)
}

type EgressProcessor interface {
	Process(ctx context.Context, call *Call, raw *Result) (*Result, error)
}

type AuditEvent struct {
	PlanID        string    `json:"plan_id,omitempty"`
	ExecutionID   string    `json:"execution_id,omitempty"`
	Approved      bool      `json:"approved"`
	Time          time.Time `json:"time"`
	TraceID       string    `json:"trace_id"`
	Principal     string    `json:"principal"`
	Agent         string    `json:"agent"`
	Tool          string    `json:"tool"`
	PolicyVersion string    `json:"policy_version"`
	ArgumentCount int       `json:"argument_count"`
	Decision      string    `json:"decision"`
	Reason        string    `json:"reason"`
	Result        string    `json:"result"`
	DownstreamMS  int64     `json:"downstream_ms"`
	// Injection lists prompt-injection signals found in the output.
	Injection []string `json:"injection,omitempty"`
	// EstimatedTokens is the estimated size of the output returned to the model.
	EstimatedTokens int `json:"estimated_tokens,omitempty"`
	// JITGrant is the access window that waived per-call approval.
	JITGrant string `json:"jit_grant,omitempty"`
}

type AuditSink interface {
	Write(ctx context.Context, event AuditEvent) error
}

// Review errors let a transport map plan-review failures to responses.
var (
	ErrPlanNotFound = errors.New("plan missing or expired")
	ErrReviewDenied = errors.New("reviewer may not take this action")
	ErrPlanConflict = errors.New("plan is not in a state that allows this action")
	// ErrTOTPInvalid: the reviewer's second factor is missing, wrong,
	// expired or already used.
	ErrTOTPInvalid = errors.New("TOTP verification failed")
)

// GrantRequest asks for a time-boxed write window for the requester itself:
// per-call approval is waived for its writes in Environment within the
// listed namespaces and upstreams, while forensics recording is forced.
type GrantRequest struct {
	Environment string
	Namespaces  []string
	Upstreams   []string
	TTLSeconds  int
	Reason      string
}

// GrantDesk issues, lists and revokes access windows. Issuing needs a
// second reviewer (with TOTP when configured).
type GrantDesk interface {
	// GrantOptions lists what requester may ask for, derived from the
	// configuration and the requester's own limits.
	GrantOptions(ctx context.Context, requester Principal) (GrantOptions, error)
	// RequestGrant opens a pending window whose subject is the requester.
	RequestGrant(ctx context.Context, request GrantRequest, requester Principal) (string, error)
	ApproveGrant(ctx context.Context, id string, reviewer Principal, totp string) error
	RevokeGrant(ctx context.Context, id string, reviewer Principal) error
	// WithdrawGrant ends one of the requester's own pending or active windows.
	WithdrawGrant(ctx context.Context, id string, requester Principal) error
	ListGrants(ctx context.Context) ([]any, error)
	// MyGrants lists the requester's own windows.
	MyGrants(ctx context.Context, requester Principal) ([]any, error)
}

// GrantOptions are the values a requester may choose for a window.
type GrantOptions struct {
	Subject      string   `json:"subject"`
	Environments []string `json:"environments"`
	Upstreams    []string `json:"upstreams"`
	// Kubernetes is set only when a visible write tool is namespace-scoped
	// (scope: namespace); without it a window is bounded by upstreams alone.
	Kubernetes    *KubernetesGrantOptions `json:"kubernetes,omitempty"`
	MaxTTLSeconds int                     `json:"maxTtlSeconds"`
}

// KubernetesGrantOptions are the namespace choices for a window. Open means
// the requester has no namespace limit: Namespaces are then only
// suggestions and any valid namespace name is accepted.
type KubernetesGrantOptions struct {
	Namespaces []string `json:"namespaces"`
	Open       bool     `json:"open"`
}

// PlanQuery filters a review queue. Empty fields match everything.
type PlanQuery struct {
	State, Owner, Tool string
	Reviewer           Principal
	Limit              int
}

// PlanDesk is the human side of two-phase approval.
type PlanDesk interface {
	List(ctx context.Context, query PlanQuery) ([]any, error)
	View(ctx context.Context, planID string, reviewer Principal) (any, error)
	// Approve and BreakGlass take the reviewer's TOTP code ("" when none).
	Approve(ctx context.Context, planID string, reviewer Principal, totp string) error
	Reject(ctx context.Context, planID string, reviewer Principal) error
	BreakGlass(ctx context.Context, planID string, reviewer Principal, reason, totp string) error
	Resolve(ctx context.Context, planID string, state, executionID string) error
}
