package broker

import (
	"context"
	"encoding/json/jsontext"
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

// Visible requires a matching business role.
func Visible(meta BindingMeta, principal Principal) bool {
	return slices.ContainsFunc(meta.Roles, func(role string) bool {
		return slices.Contains(principal.Roles, role)
	})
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

// SecretLease is a short-lived credential bundle injected into one connector call.
type SecretLease struct {
	Ref     string
	Values  map[string]string
	Expires time.Time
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

type EgressProcessor interface {
	Process(ctx context.Context, call *Call, raw *Result) (*Result, error)
}

const AuditConfigEffectiveRead = "config_effective_read"

type AuditEvent struct {
	Time      time.Time    `json:"time"`
	TraceID   string       `json:"trace_id"`
	Principal string       `json:"principal"`
	Agent     string       `json:"agent"`
	Tool      string       `json:"tool"`
	Decision  DecisionKind `json:"decision"`
	Result    string       `json:"result"`
	Reason    string       `json:"reason,omitzero"`
	Error     string       `json:"error,omitzero"`

	Upstream string              `json:"upstream,omitzero"`
	Scopes   map[string][]string `json:"scopes,omitzero"`
	ClientIP string              `json:"client_ip,omitzero"`

	PlanID      string `json:"plan_id,omitzero"`
	ExecutionID string `json:"execution_id,omitzero"`
	Approved    bool   `json:"approved,omitzero"`
	// JITGrant is the access window that waived per-call approval.
	JITGrant string `json:"jit_grant,omitzero"`

	PolicyVersion string `json:"policy_version,omitzero"`
	ArgumentCount int    `json:"argument_count,omitzero"`
	DownstreamMS  int64  `json:"downstream_ms,omitzero"`
	// EstimatedTokens is the estimated size of the output returned to the model.
	EstimatedTokens int `json:"estimated_tokens,omitzero"`
	// Injection lists prompt-injection signals found in the output.
	Injection     []string       `json:"injection,omitzero"`
	DLPFindings   map[string]int `json:"dlpFindings,omitempty"`
	ConfigDetails jsontext.Value `json:"config_details,omitzero"`
}

type AuditSink interface {
	Write(ctx context.Context, event AuditEvent) error
}

// AuditStore persists and queries audit events.
type AuditStore interface {
	AuditSink
	Search(ctx context.Context, q AuditQuery) ([]AuditEvent, error)
	SearchPage(ctx context.Context, q AuditQuery) (AuditPage, error)
	Summarize(ctx context.Context, since, until time.Time, buckets int) (AuditSummary, error)
	Prune(ctx context.Context, before time.Time) (int64, error)
}

// Sealer encrypts and decrypts stored payloads bound to a record ID.
type Sealer interface {
	Seal(recordID string, plain []byte) (string, error)
	Open(recordID, stored string) ([]byte, error)
}

type clientIPCtxKey struct{}

// WithClientIP attaches the caller's IP address to ctx for audit logging.
func WithClientIP(ctx context.Context, ip string) context.Context {
	if ip == "" {
		return ctx
	}
	return context.WithValue(ctx, clientIPCtxKey{}, ip)
}

// ClientIPFromContext returns the caller's IP address attached to ctx, or "".
func ClientIPFromContext(ctx context.Context) string {
	ip, _ := ctx.Value(clientIPCtxKey{}).(string)
	return ip
}

// Review errors let a transport map plan-review failures to responses.
var (
	ErrPlanNotFound = errors.New("plan missing or expired")
	ErrReviewDenied = errors.New("reviewer may not take this action")
	ErrPlanConflict = errors.New("plan is not in a state that allows this action")
	// ErrUnknownUpstream is an upstream name the gateway does not serve.
	ErrUnknownUpstream = errors.New("unknown upstream")
	// ErrTOTPInvalid: the reviewer's second factor is missing, wrong,
	// expired or already used.
	ErrTOTPInvalid                 = errors.New("TOTP verification failed")
	ErrTOTPNotEnrolled             = errors.New("TOTP is not enrolled")
	ErrTOTPReplay                  = errors.New("TOTP code already used")
	ErrTOTPVerificationUnavailable = errors.New("TOTP verification unavailable")
)

// GrantRequest asks for a time-boxed write window for the requester itself:
// per-call approval is waived for its writes within the
// listed resource scopes and upstreams, while forensics recording is forced.
type GrantRequest struct {
	Scopes     map[string][]string
	Upstreams  []string
	TTLSeconds int
	Reason     string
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
	ListGrants(ctx context.Context) ([]GrantView, error)
	// MyGrants lists the requester's own windows.
	MyGrants(ctx context.Context, requester Principal) ([]GrantView, error)
}

// GrantOptions are the values a requester may choose for a window.
type GrantOptions struct {
	Subject   string   `json:"subject"`
	Upstreams []string `json:"upstreams"`
	// Scopes is set per scope key when a visible write tool is scoped
	// (scope != "" && scope != "upstream"); without it a window is bounded by upstreams alone.
	Scopes        map[string]ScopeGrantOptions `json:"scopes,omitempty"`
	MaxTTLSeconds int                          `json:"maxTtlSeconds"`
}

// ScopeGrantOptions are the choices for one scope dimension in a window. Open
// means the requester has no limit for that dimension: Values are then only
// suggestions and any valid value is accepted.
type ScopeGrantOptions struct {
	Values []string `json:"values"`
	Open   bool     `json:"open"`
}

// PlanQuery filters a review queue. Empty fields match everything.
type PlanQuery struct {
	State, Owner, Tool string
	Reviewer           Principal
	Limit              int
}

// PlanDesk is the human side of two-phase approval.
type PlanDesk interface {
	List(ctx context.Context, query PlanQuery) ([]PlanView, error)
	View(ctx context.Context, planID string, reviewer Principal) (PlanView, error)
	// Approve and BreakGlass take the reviewer's TOTP code ("" when none).
	Approve(ctx context.Context, planID string, reviewer Principal, totp string) error
	Reject(ctx context.Context, planID string, reviewer Principal) error
	BreakGlass(ctx context.Context, planID string, reviewer Principal, reason, totp string) error
	// Resolve settles a plan with an uncertain outcome; actor may not be its owner.
	Resolve(ctx context.Context, planID string, actor Principal, state, executionID string) error
}
