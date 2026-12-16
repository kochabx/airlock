// Package broker is the gateway's security kernel: the domain model shared by
// every adapter, the ports adapters implement, and the onion-style pipeline
// that carries a call through them. It depends only on the standard library.
package broker

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
)

type AccessLevel string

const (
	AccessDeny        AccessLevel = "deny"
	AccessRead        AccessLevel = "read"
	AccessWrite       AccessLevel = "write"
	AccessDestructive AccessLevel = "destructive"
)

type DecisionKind string

const (
	DecisionDeny            DecisionKind = "deny"
	DecisionAllow           DecisionKind = "allow"
	DecisionRequireApproval DecisionKind = "require_approval"
)

// RedactProfile levels, ordered from least to most strict.
const (
	RedactStandard = "standard"
	RedactStrict   = "strict"
	RedactMaximum  = "strict_pii_and_secrets"
)

// Capability kinds.
const (
	KindTool     = "tool"
	KindResource = "resource"
	KindPrompt   = "prompt"
	KindA2ATask  = "a2a_task"
	KindLLM      = "llm"
)

// Downstream MCP transports.
const (
	TransportStdio = "stdio"
	TransportHTTP  = "http"
	// TransportOpenAPI serves declared REST operations as virtual MCP tools.
	TransportOpenAPI = "openapi"
)

// ScopeUpstream describes tools whose target is the entire upstream.
const ScopeUpstream = "upstream"

// AgentConsole is the agent identifier used by management console operations.
const AgentConsole = "console"

// Environment names recognized by built-in policies and checks.
const (
	EnvProduction = "production"
	EnvProd       = "prod"
)

// IsProduction reports whether env names a production environment ("prod" or "production", case-insensitive).
func IsProduction(env string) bool {
	return strings.EqualFold(env, EnvProduction) || strings.EqualFold(env, EnvProd)
}

var scopeKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// ValidScopeKey reports whether key is a valid custom resource scope dimension (not "upstream").
func ValidScopeKey(key string) bool { return scopeKeyPattern.MatchString(key) && key != ScopeUpstream }

// ValidToolScope reports whether scope is valid on a tool or rule (empty, "upstream", or a valid scope key).
func ValidToolScope(scope string) bool {
	return scope == "" || scope == ScopeUpstream || ValidScopeKey(scope)
}

// IsScoped reports whether scope names a resource dimension (not empty or "upstream").
func IsScoped(scope string) bool { return scope != "" && scope != ScopeUpstream }

// CloneScopes returns a deep copy of scopes (nil if input is nil).
func CloneScopes(scopes map[string][]string) map[string][]string {
	if scopes == nil {
		return nil
	}
	out := make(map[string][]string, len(scopes))
	for k, v := range scopes {
		out[k] = slices.Clone(v)
	}
	return out
}

// ExecutePlanTool is the gateway-owned tool that runs an authorized plan.
const ExecutePlanTool = "gateway.execute_plan"

// PlanStatusTool is the gateway-owned read-only tool that reports a plan's
// state and redacted result summary.
const PlanStatusTool = "gateway.plan_status"

// PlanIDArg is the argument both plan tools take, and the key a planned
// call's result reports the new plan under.
const PlanIDArg = "plan_id"

// AccountKind distinguishes interactive users from service accounts.
type AccountKind string

const (
	AccountKindUser    AccountKind = "user"
	AccountKindService AccountKind = "service"
)

// Principal is resolved by ingress from trusted credentials, never from model input.
type Principal struct {
	StaffRoles  []string
	Subject     string
	AccountKind AccountKind
	Agent       string
	Tenant      string
	Environment string
	Roles       []string
	AllowedEnvs []string
	// AllowedScopes limits scoped tools per dimension (e.g. "namespace", "database");
	// an omitted/empty slice or one containing "*" places no limit for that dimension.
	AllowedScopes map[string][]string
	SessionID     string
	// EphemeralSession: SessionID lives for one request only (stateless HTTP
	// without a session header), so it cannot carry per-session counters.
	EphemeralSession bool
	// ConsoleURL is the management console as this caller reaches the
	// gateway (empty when no console is served); plan results link to it
	// when approval.reviewUrl is not set.
	ConsoleURL string
}

// Obligations are emitted by policy and enforced by the data plane.
type Obligations struct {
	ApprovalQuorum  int            `json:"approvalQuorum,omitempty"`
	ApproverRoles   []string       `json:"approverRoles,omitempty"`
	DryRunFirst     bool           `json:"dryRunFirst,omitempty"`
	PlanTTLSeconds  int            `json:"planTtlSeconds,omitempty"`
	RedactProfile   string         `json:"redactProfile,omitempty"`
	Pseudonymize    bool           `json:"pseudonymize,omitempty"`
	MaxOutputBytes  int            `json:"maxOutputBytes,omitempty"`
	MaxOutputLines  int            `json:"maxOutputLines,omitempty"`
	ForcedArgs      map[string]any `json:"forcedArgs,omitempty"`
	RecordForensics bool           `json:"recordForensics,omitempty"`
	// BlockPromptInjection withholds output that looks like instructions to
	// the model instead of only flagging it.
	BlockPromptInjection bool     `json:"blockPromptInjection,omitempty"`
	RequiredUnknowns     []string `json:"requiredUnknowns,omitempty"`
}

type Decision struct {
	Kind          DecisionKind
	PolicyVersion string
	Reasons       []string
	Obligations   Obligations
}

// Reason returns the primary reason, or "" when none was given.
func (d Decision) Reason() string {
	if len(d.Reasons) == 0 {
		return ""
	}
	return d.Reasons[0]
}

// BindingMeta is the policy-relevant description of an exposed capability.
type BindingMeta struct {
	Aliases, Keywords []string
	ContextArgs       map[string]string
	Kind              string // "tool" | "resource" | "prompt"
	Name              string
	Description       string
	Access            AccessLevel
	Scope             string
	ScopeArg          string
	Impact            string
	Approval          bool
	Connector         string // backend that serves the capability
	Downstream        string // downstream tool name, resource URI template or prompt name
	Fingerprint       string // hash of everything the binding exposes and targets
	SecretRef         string // credential the connector receives per call
	Roles             []string
	Tenants           []string
	Canonical         CanonicalSpec
	InputSchema       map[string]any // schema exposed to clients (tools and prompts)
	// MCP write tools: how to preview a change and check its outcome.
	DryRunTool string
	DryRunArgs map[string]any
	StatusTool string
	// Route sends calls to one of several upstreams by an argument value.
	Route *Route
	// ParamLocks are static argument values the administrator pinned; they
	// are enforced before canonicalization and policy, and an OPA forcedArgs
	// obligation that disagrees with one fails closed.
	ParamLocks    map[string]any
	ParamLockMode string // reject (default) | override
}

// SameValue compares two decoded JSON values, so 3 and 3.0 (or an int
// from YAML and a float64 from JSON) are equal.
func SameValue(a, b any) bool {
	ra, errA := json.Marshal(a, json.Deterministic(true))
	rb, errB := json.Marshal(b, json.Deterministic(true))
	if errA != nil || errB != nil {
		return false
	}
	var na, nb any
	if json.Unmarshal(ra, &na) != nil || json.Unmarshal(rb, &nb) != nil {
		return false
	}
	return reflect.DeepEqual(na, nb)
}

// Param lock modes.
const (
	ParamLockReject   = "reject"
	ParamLockOverride = "override"
)

// Route picks a server per call from a trusted, administrator-defined table
// keyed by the value of one argument (for example cluster: dev | prod).
type Route struct {
	Arg     string
	Strip   bool // remove Arg before forwarding to the downstream
	Targets map[string]RouteTarget
}

// RouteTarget is where one routing value leads. Environment, when set,
// replaces the caller's environment in policy input.
type RouteTarget struct {
	Upstream    string `json:"upstream"`
	Environment string `json:"environment,omitempty"`
	SecretRef   string `json:"secretRef,omitempty"`
}

// Routed resolves the route for args: the returned binding names the target
// server and credential. It returns the routing value as well. Bindings
// without a route are returned unchanged.
func (m BindingMeta) Routed(args map[string]any) (BindingMeta, string, RouteTarget, error) {
	if m.Route == nil {
		return m, "", RouteTarget{}, nil
	}
	value, _ := args[m.Route.Arg].(string)
	target, ok := m.Route.Targets[value]
	if !ok {
		return m, "", RouteTarget{}, fmt.Errorf("argument %q must name a configured target", m.Route.Arg)
	}
	m.Connector = target.Upstream
	if target.SecretRef != "" {
		m.SecretRef = target.SecretRef
	}
	return m, value, target, nil
}

// DownstreamArgs returns the arguments sent to the downstream tool: the
// routing argument is removed when the route strips it.
func (m BindingMeta) DownstreamArgs(args map[string]any) map[string]any {
	if m.Route == nil || !m.Route.Strip {
		return args
	}
	if _, ok := args[m.Route.Arg]; !ok {
		return args
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		if k != m.Route.Arg {
			out[k] = v
		}
	}
	return out
}

// Exposed returns the descriptor clients see for a binding.
func (m BindingMeta) Exposed() Descriptor {
	return Descriptor{
		Name:        m.Name,
		Description: m.Description,
		Annotations: map[string]any{"readOnlyHint": m.Access == AccessRead},
		InputSchema: m.InputSchema,
	}
}

// CanonicalSpec says which argument holds a command and how to parse it.
type CanonicalSpec struct {
	Kind         string `json:"kind,omitempty"` // "shell" | "sql" | "k8s"
	Arg          string `json:"arg,omitempty"`
	AssetArg     string `json:"assetArg,omitempty"`
	NamespaceArg string `json:"namespaceArg,omitempty"`
	NameArg      string `json:"nameArg,omitempty"`
	Group        string `json:"group,omitempty"`
	Version      string `json:"version,omitempty"`
	Resource     string `json:"resource,omitempty"`
	Verb         string `json:"verb,omitempty"`
	// Dialect of SQL ("" means mysql).
	Dialect string `json:"dialect,omitempty"`
	// RequiredLabels a PromQL/LogQL selector must match on (one of them).
	RequiredLabels []string `json:"requiredLabels,omitempty"`
	// ReadOnlyCommands extends the Redis read-only whitelist.
	ReadOnlyCommands []string `json:"readOnlyCommands,omitempty"`
}

// Call is the context carried through the whole pipeline.
type Call struct {
	// TargetFingerprint binds an approval to the configured downstream target.
	TargetFingerprint string
	TraceID           string
	Timestamp         time.Time
	Kind              string
	Name              string // capability name requested by the agent
	Principal         Principal
	RawArgs           []byte
	Args              map[string]any
	Facts             map[string]any
	Binding           BindingMeta
	Access            AccessLevel
	Decision          Decision

	// Injection holds prompt-injection signals egress found in the output.
	Injection []string
	// EstimatedTokens is egress's estimate of the output's size in tokens.
	EstimatedTokens int

	// AllowDeferredJSON lets egress hand a complete oversized value to tool delivery.
	AllowDeferredJSON bool

	// Plan execution state.
	PlanID      string
	Executing   bool // the call runs an authorized plan
	Approved    bool
	ExecutionID string

	DownstreamMS int64

	// JITGrant is the access window that waived per-call approval.
	JITGrant string
}

// Environment is the call's effective environment: the administrator's
// route table when the tool routes by argument, else the asset inventory
// when the call names an asset, else the principal's; never what the model
// claims.
func (c *Call) Environment() string {
	env := c.Principal.Environment
	if asset, ok := c.Facts["asset"].(map[string]any); ok {
		if assetEnv, ok := asset["environment"].(string); ok && assetEnv != "" {
			env = assetEnv
		}
	}
	if route, ok := c.Facts["route"].(map[string]any); ok {
		if routeEnv, ok := route["environment"].(string); ok && routeEnv != "" {
			env = routeEnv
		}
	}
	return env
}

// InlineBudget applies to complete JSON after egress inspection.
type InlineBudget struct {
	MaxBytes int
	MaxLines int
}

// SanitizedJSON pairs a decoded value with its inspected wire representation.
type SanitizedJSON struct {
	Value   any
	Encoded jsontext.Value
}

type Result struct {
	SanitizedJSON     *SanitizedJSON
	JSONBudget        *InlineBudget
	Data              any
	Text              string
	Content           []string // text parts returned by the downstream
	RedactionsApplied int
	Truncated         bool
	Metadata          map[string]any

	// Outcome is the audit result for a successful call, such as "success" or "planned".
	Outcome string
	// Trusted marks data produced by the gateway itself; egress leaves it unchanged.
	Trusted bool
}

type Handler func(ctx context.Context, call *Call) (*Result, error)
type Middleware func(next Handler) Handler

type Pipeline struct {
	chain Handler
}

// NewPipeline wraps terminal so that middlewares[0] runs first.
func NewPipeline(terminal Handler, middlewares ...Middleware) *Pipeline {
	h := terminal
	for _, middleware := range slices.Backward(middlewares) {
		h = middleware(h)
	}
	return &Pipeline{chain: h}
}

func (p *Pipeline) Execute(ctx context.Context, call *Call) (*Result, error) {
	return p.chain(ctx, call)
}
