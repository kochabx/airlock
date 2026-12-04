package policy

import (
	"context"
	jsonv1 "encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	"airlock/internal/broker"
)

// Veto is a plugin policy layer. It can only deny, never relax a decision.
type Veto interface {
	Check(ctx context.Context, tool string, input map[string]any) error
}

// RedactProfiles are ordered from least to most strict.
var RedactProfiles = []string{"", "standard", "strict", "strict_pii_and_secrets"}

// Engine evaluates the active policy and, optionally, a shadow candidate.
// Both are swapped atomically without locking the request path.
type Engine struct {
	current atomic.Pointer[Compiled]
	shadow  atomic.Pointer[Compiled]
	Vetoes  []Veto
	Logger  *slog.Logger
	// OnShadowDiff is called when the shadow decision differs from the active one.
	OnShadowDiff func(ctx context.Context, call *broker.Call, active, shadow broker.Decision)
}

var _ broker.PolicyEngine = (*Engine)(nil)

func NewEngine(active *Compiled) *Engine {
	e := &Engine{Logger: slog.New(slog.DiscardHandler)}
	e.current.Store(active)
	return e
}

// Swap installs a new active policy for every following call.
func (e *Engine) Swap(c *Compiled) { e.current.Store(c) }

// SetShadow installs (or with nil removes) a shadow policy that is evaluated
// and compared but never enforced.
func (e *Engine) SetShadow(c *Compiled) { e.shadow.Store(c) }

func (e *Engine) Version() string { return e.current.Load().Version() }

// Input is the OPA input document. Identity comes from the trusted principal.
// The environment comes from the administrator's route table when the tool
// routes by argument, else from the asset inventory when the call names an
// asset, else from the principal; never from what the model claims.
func Input(call *broker.Call) map[string]any {
	env := call.Environment()
	facts := call.Facts
	if facts == nil {
		facts = map[string]any{}
	}
	return map[string]any{
		"subject": call.Principal.Subject, "agent": call.Principal.Agent, "session": call.Principal.SessionID,
		"tenant": call.Principal.Tenant, "roles": orEmpty(call.Principal.Roles), "allowedEnvs": orEmpty(call.Principal.AllowedEnvs),
		"allowedNamespaces": orEmpty(call.Principal.AllowedNamespaces),
		"env":               env, "principalEnv": call.Principal.Environment, "kind": call.Kind,
		"tool": call.Binding.Name, "access": string(call.Binding.Access), "scope": call.Binding.Scope, "args": call.Args, "facts": facts,
		"time": call.Timestamp.UTC().
			Format(time.RFC3339Nano),
		"impact": call.Binding.Impact, "approval": call.Binding.Approval,
	}
}

func orEmpty(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func (e *Engine) Evaluate(ctx context.Context, call *broker.Call) (broker.Decision, error) {
	if call.Timestamp.IsZero() {
		call.Timestamp = time.Now()
	}
	input := Input(call)
	active := e.current.Load()
	decision, err := evaluate(ctx, active, input)
	if err == nil && decision.Kind != broker.DecisionDeny {
		for _, veto := range e.Vetoes {
			if vetoErr := veto.Check(ctx, call.Binding.Name, input); vetoErr != nil {
				decision.Kind, decision.Reasons = broker.DecisionDeny, []string{"plugin_policy_denied"}
				break
			}
		}
	}
	if shadow := e.shadow.Load(); shadow != nil {
		candidate, shadowErr := evaluate(ctx, shadow, input)
		if shadowErr != nil || candidate.Kind != decision.Kind ||
			!reflect.DeepEqual(candidate.Obligations, decision.Obligations) {
			e.Logger.Info(
				"shadow policy decision differs",
				"tool",
				call.Binding.Name,
				"active",
				decision.Kind,
				"shadow",
				candidate.Kind,
				"shadow_version",
				shadow.Version(),
				"error",
				shadowErr,
			)
			if e.OnShadowDiff != nil {
				e.OnShadowDiff(ctx, call, decision, candidate)
			}
		}
	}
	return decision, err
}

// layerDecision is one layer's output document.
type layerDecision struct {
	Decision    string             `json:"decision"`
	Reason      string             `json:"reason,omitempty"`
	Reasons     []string           `json:"reasons,omitempty"`
	Obligations broker.Obligations `json:"obligations"`
}

func evaluate(ctx context.Context, compiled *Compiled, input map[string]any) (broker.Decision, error) {
	denied := broker.Decision{
		Kind:          broker.DecisionDeny,
		PolicyVersion: compiled.Version(),
		Reasons:       []string{"policy_error"},
	}
	layers, err := compiled.layers(ctx, input)
	if err != nil {
		return denied, err
	}
	var docs []layerDecision
	for _, name := range []string{"platform", "environment", "tenant"} {
		doc, err := parseLayer(layers[name])
		if err != nil {
			return denied, fmt.Errorf("layer %s: %w", name, err)
		}
		docs = append(docs, doc)
	}
	custom, _ := layers["custom"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(custom)) {
		doc, err := parseLayer(custom[name])
		if err != nil {
			return denied, fmt.Errorf("layer custom.%s: %w", name, err)
		}
		docs = append(docs, doc)
	}
	decision, err := Merge(docs...)
	decision.PolicyVersion = compiled.Version()
	return decision, err
}

// parseLayer reads a layer's decision document straight from the values
// OPA returns, without re-encoding it as JSON. Any unknown member, including
// an unknown obligation, is an error so the decision fails closed.
func parseLayer(value any) (layerDecision, error) {
	var doc layerDecision
	m, ok := value.(map[string]any)
	if !ok {
		return doc, fmt.Errorf("invalid decision document: %T", value)
	}
	for key, v := range m {
		var err error
		switch key {
		case "decision":
			doc.Decision, err = asString(key, v)
		case "reason":
			doc.Reason, err = asString(key, v)
		case "reasons":
			doc.Reasons, err = asStrings(key, v)
		case "obligations":
			doc.Obligations, err = parseObligations(v)
		default:
			err = fmt.Errorf("unknown member %q", key)
		}
		if err != nil {
			return layerDecision{}, fmt.Errorf("invalid decision document: %w", err)
		}
	}
	if doc.Reason != "" {
		doc.Reasons = append([]string{doc.Reason}, doc.Reasons...)
	}
	return doc, nil
}

func parseObligations(value any) (broker.Obligations, error) {
	var o broker.Obligations
	if value == nil {
		return o, nil
	}
	m, ok := value.(map[string]any)
	if !ok {
		return o, fmt.Errorf("obligations must be an object")
	}
	for key, v := range m {
		var err error
		switch key {
		case "approvalQuorum":
			o.ApprovalQuorum, err = asInt(key, v)
		case "approverRoles":
			o.ApproverRoles, err = asStrings(key, v)
		case "dryRunFirst":
			o.DryRunFirst, err = asBool(key, v)
		case "planTtlSeconds":
			o.PlanTTLSeconds, err = asInt(key, v)
		case "redactProfile":
			o.RedactProfile, err = asString(key, v)
		case "pseudonymize":
			o.Pseudonymize, err = asBool(key, v)
		case "maxOutputBytes":
			o.MaxOutputBytes, err = asInt(key, v)
		case "maxOutputLines":
			o.MaxOutputLines, err = asInt(key, v)
		case "forcedArgs":
			forced, isMap := v.(map[string]any)
			if !isMap {
				err = fmt.Errorf("%s must be an object", key)
			}
			o.ForcedArgs = maps.Clone(forced)
		case "recordForensics":
			o.RecordForensics, err = asBool(key, v)
		case "blockPromptInjection":
			o.BlockPromptInjection, err = asBool(key, v)
		case "requiredUnknowns":
			o.RequiredUnknowns, err = asStrings(key, v)
		default:
			err = fmt.Errorf("unknown obligation %q", key)
		}
		if err != nil {
			return broker.Obligations{}, err
		}
	}
	return o, nil
}

func asString(key string, v any) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", key)
	}
	return s, nil
}

func asBool(key string, v any) (bool, error) {
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("%s must be a boolean", key)
	}
	return b, nil
}

func asStrings(key string, v any) ([]string, error) {
	items, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s must be a list", key)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%s must contain strings", key)
		}
		out = append(out, s)
	}
	return out, nil
}

// asInt accepts the number types OPA produces (json.Number from rego
// results, float64 or int from Go-built inputs).
func asInt(key string, v any) (int, error) {
	switch n := v.(type) {
	case jsonv1.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, fmt.Errorf("%s must be an integer", key)
		}
		return int(i), nil
	case float64:
		if n != float64(int(n)) {
			return 0, fmt.Errorf("%s must be an integer", key)
		}
		return int(n), nil
	case int:
		return n, nil
	case int64:
		return int(n), nil
	}
	return 0, fmt.Errorf("%s must be an integer", key)
}

var rank = map[string]int{
	string(broker.DecisionAllow):           0,
	string(broker.DecisionRequireApproval): 1,
	string(broker.DecisionDeny):            2,
}

// Merge combines layer decisions monotonically: the strictest decision wins
// and obligations only ever tighten. Conflicting forced arguments deny.
func Merge(layers ...layerDecision) (broker.Decision, error) {
	out := broker.Decision{Kind: broker.DecisionAllow}
	strictest := 0
	var allowReasons []string
	for _, layer := range layers {
		r, known := rank[layer.Decision]
		if !known {
			return broker.Decision{
				Kind:    broker.DecisionDeny,
				Reasons: []string{"policy_error"},
			}, fmt.Errorf(
				"unknown decision %q",
				layer.Decision,
			)
		}
		switch {
		case r > strictest:
			strictest, out.Reasons = r, slices.Clone(layer.Reasons)
		case r == strictest && r > 0:
			out.Reasons = append(out.Reasons, layer.Reasons...)
		case r == 0:
			allowReasons = append(allowReasons, layer.Reasons...)
		}
		if err := tighten(&out.Obligations, layer.Obligations); err != nil {
			return broker.Decision{Kind: broker.DecisionDeny, Reasons: []string{"obligation_conflict"}}, nil
		}
	}
	for kind, r := range rank {
		if r == strictest {
			out.Kind = broker.DecisionKind(kind)
		}
	}
	if strictest == 0 {
		out.Reasons = allowReasons
	}
	if out.Kind == broker.DecisionDeny && len(out.Reasons) == 0 {
		out.Reasons = []string{"outside_read_allowlist"}
	}
	return out, nil
}

func tighten(dst *broker.Obligations, src broker.Obligations) error {
	dst.ApprovalQuorum = max(dst.ApprovalQuorum, src.ApprovalQuorum)
	for _, role := range src.ApproverRoles {
		if !slices.Contains(dst.ApproverRoles, role) {
			dst.ApproverRoles = append(dst.ApproverRoles, role)
		}
	}
	dst.DryRunFirst = dst.DryRunFirst || src.DryRunFirst
	dst.PlanTTLSeconds = minPositive(dst.PlanTTLSeconds, src.PlanTTLSeconds)
	a, b := slices.Index(RedactProfiles, dst.RedactProfile), slices.Index(RedactProfiles, src.RedactProfile)
	if a < 0 || b < 0 {
		return errors.New("unknown redact profile")
	}
	if b > a {
		dst.RedactProfile = src.RedactProfile
	}
	dst.Pseudonymize = dst.Pseudonymize || src.Pseudonymize
	dst.MaxOutputBytes = minPositive(dst.MaxOutputBytes, src.MaxOutputBytes)
	dst.MaxOutputLines = minPositive(dst.MaxOutputLines, src.MaxOutputLines)
	for key, value := range src.ForcedArgs {
		if dst.ForcedArgs == nil {
			dst.ForcedArgs = map[string]any{}
		}
		if existing, ok := dst.ForcedArgs[key]; ok && !reflect.DeepEqual(existing, value) {
			return fmt.Errorf("conflicting forced argument %q", key)
		}
		dst.ForcedArgs[key] = value
	}
	dst.RecordForensics = dst.RecordForensics || src.RecordForensics
	dst.BlockPromptInjection = dst.BlockPromptInjection || src.BlockPromptInjection
	for _, unknown := range src.RequiredUnknowns {
		if !slices.Contains(dst.RequiredUnknowns, unknown) {
			dst.RequiredUnknowns = append(dst.RequiredUnknowns, unknown)
		}
	}
	return nil
}

func minPositive(a, b int) int {
	switch {
	case a <= 0:
		return b
	case b <= 0:
		return a
	}
	return min(a, b)
}

// Middleware is the policy enforcement point. validate re-checks arguments
// after forced arguments are applied.
func Middleware(engine broker.PolicyEngine, validate func(context.Context, *broker.Call) error) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			message := "request denied by policy"
			if call.Executing {
				message = broker.MessagePlanNotAuthorized
			}
			decision, err := engine.Evaluate(ctx, call)
			call.Decision = decision
			if err != nil || decision.Kind == broker.DecisionDeny {
				call.Decision.Kind = broker.DecisionDeny
				return nil, broker.Reject(broker.OutcomeRejected, message)
			}
			if o := decision.Obligations; len(o.RequiredUnknowns) > 0 {
				call.Decision.Kind = broker.DecisionDeny
				return nil, broker.Deny(
					broker.OutcomeRejected,
					broker.ReasonObligationUnsupported+":"+o.RequiredUnknowns[0],
					message,
				)
			}
			// Static paramLocks only tighten: an obligation that forces a
			// different value for a locked argument fails closed.
			for key, value := range decision.Obligations.ForcedArgs {
				if locked, ok := call.Binding.ParamLocks[key]; ok && !broker.SameValue(locked, value) {
					call.Decision.Kind = broker.DecisionDeny
					return nil, broker.Deny(broker.OutcomeRejected, "forced_args_conflict", message)
				}
			}
			if forced := decision.Obligations.ForcedArgs; len(forced) > 0 && call.Executing {
				for key, value := range forced {
					if !reflect.DeepEqual(call.Args[key], value) {
						call.Decision.Kind = broker.DecisionDeny
						return nil, broker.Deny(broker.OutcomeRejected, "forced_args_changed", message)
					}
				}
			} else if len(forced) > 0 {
				args := maps.Clone(call.Args)
				maps.Copy(args, forced)
				call.Args = args
				if validate != nil {
					if err := validate(ctx, call); err != nil {
						call.Decision.Kind = broker.DecisionDeny
						return nil, broker.Deny(broker.OutcomeRejected, "forced_args_invalid", message)
					}
				}
			}
			if call.Access == broker.AccessRead && decision.Kind != broker.DecisionAllow {
				return nil, broker.Reject(broker.OutcomeRejected, message)
			}
			return next(ctx, call)
		}
	}
}

// EvaluateInput evaluates a raw input document against a compiled policy,
// for offline regression and shadow comparison.
func EvaluateInput(ctx context.Context, compiled *Compiled, input map[string]any) (broker.Decision, error) {
	return evaluate(ctx, compiled, input)
}
