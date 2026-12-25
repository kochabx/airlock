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
	"sync"
	"sync/atomic"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"

	"go.opentelemetry.io/otel"
)

// Veto is a plugin policy layer. It can only deny, never relax a decision.
type Veto interface {
	Check(ctx context.Context, tool string, input map[string]any) error
}

type policyState struct {
	active  *Compiled
	shadow  *Compiled
	resolve func(context.Context) (*Compiled, *Compiled)
}

// Engine evaluates the active policy and, optionally, a shadow candidate.
// Both are swapped atomically without locking the request path.
type Engine struct {
	stateMu  sync.Mutex
	state    atomic.Pointer[policyState]
	vetoesMu sync.RWMutex
	Vetoes   []Veto
	Logger  *slog.Logger
	// OnShadowDiff is called (from a shadow worker) when the shadow
	// decision differs from the active one.
	OnShadowDiff func(diff ShadowDiff)

	// Shadow evaluation runs off the request path on a bounded queue; a
	// full queue drops the comparison and counts it.
	shadowOnce    sync.Once
	shadowJobs    chan shadowJob
	shadowPending sync.WaitGroup
	shadowDropped atomic.Int64
	shadowMu      sync.RWMutex // orders queueing against Close
	shadowClosed  bool
}

// ShadowDiff is one call on which the shadow policy decided differently.
type ShadowDiff struct {
	Tool, Subject, TraceID string
	Active, Shadow         broker.Decision
	Err                    error
}

type shadowJob struct {
	compiled *Compiled
	input    map[string]any
	active   broker.Decision
	tool     string
	subject  string
	traceID  string
}

const (
	shadowWorkers = 2
	shadowBacklog = 256
)

var shadowDroppedCounter, _ = otel.Meter("airlock/policy").Int64Counter("airlock.policy.shadow.dropped")

// ShadowDropped is how many shadow comparisons a full queue dropped.
func (e *Engine) ShadowDropped() int64 { return e.shadowDropped.Load() }

func (e *Engine) startShadow() {
	e.shadowJobs = make(chan shadowJob, shadowBacklog)
	for range shadowWorkers {
		go func() {
			for job := range e.shadowJobs {
				e.compareShadow(job)
				e.shadowPending.Done()
			}
		}()
	}
}

// Close stops the shadow workers after the queued comparisons ran.
func (e *Engine) Close() {
	e.shadowMu.Lock()
	if e.shadowClosed {
		e.shadowMu.Unlock()
		return
	}
	e.shadowClosed = true
	e.shadowMu.Unlock()
	e.shadowOnce.Do(func() {}) // never start workers after Close
	if e.shadowJobs != nil {
		e.shadowPending.Wait()
		close(e.shadowJobs)
	}
}

// flushShadow waits for the queued shadow comparisons (tests).
func (e *Engine) flushShadow() { e.shadowPending.Wait() }

// queueShadow queues job for the shadow workers. job.input is the live
// request input: it is deep-copied only once the queue has room, so a
// saturated shadow costs a dropped counter, not a copy per call.
func (e *Engine) queueShadow(ctx context.Context, job shadowJob) {
	e.shadowMu.RLock()
	defer e.shadowMu.RUnlock()
	if e.shadowClosed {
		return
	}
	e.shadowOnce.Do(e.startShadow)
	if len(e.shadowJobs) >= cap(e.shadowJobs) {
		e.shadowDropped.Add(1)
		shadowDroppedCounter.Add(ctx, 1)
		return
	}
	job.input = cloneJSON(job.input).(map[string]any)
	e.shadowPending.Add(1)
	select {
	case e.shadowJobs <- job:
	default:
		e.shadowPending.Done()
		e.shadowDropped.Add(1)
		shadowDroppedCounter.Add(ctx, 1)
	}
}

func (e *Engine) compareShadow(job shadowJob) {
	ctx, cancel := context.WithTimeout(context.Background(), shadowTimeout)
	defer cancel()
	candidate, err := evaluate(ctx, job.compiled, job.input)
	// The shadow sees the same plugin vetoes as the active policy, so the
	// comparison is between what each would enforce.
	if err == nil && candidate.Kind != broker.DecisionDeny {
		for _, veto := range e.Vetoes {
			if !job.compiled.vetoEnabled(veto) {
				continue
			}
			if veto.Check(ctx, job.tool, job.input) != nil {
				candidate.Kind, candidate.Reasons = broker.DecisionDeny, []string{vetoReason(veto)}
				break
			}
		}
	}
	if err == nil && candidate.Kind == job.active.Kind && reflect.DeepEqual(candidate.Obligations, job.active.Obligations) {
		return
	}
	e.Logger.Info("shadow policy decision differs", "tool", job.tool, "active", job.active.Kind,
		"shadow", candidate.Kind, "shadow_version", job.compiled.Version(), "error", err)
	if e.OnShadowDiff != nil {
		e.OnShadowDiff(ShadowDiff{Tool: job.tool, Subject: job.subject, TraceID: job.traceID,
			Active: job.active, Shadow: candidate, Err: err})
	}
}

// shadowTimeout bounds one shadow evaluation.
const shadowTimeout = 5 * time.Second

// cloneJSON deep-copies a JSON-shaped value, so a shadow worker never
// shares maps or slices with the request that may still change them.
func cloneJSON(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[k] = cloneJSON(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = cloneJSON(item)
		}
		return out
	case []string:
		return slices.Clone(v)
	}
	return v
}

var _ broker.PolicyEngine = (*Engine)(nil)

func NewEngine(active *Compiled) *Engine {
	e := &Engine{Logger: slog.New(slog.DiscardHandler)}
	e.state.Store(&policyState{active: active})
	return e
}

// SetSnapshot installs a request-scoped policy resolver, replacing any static
// active/shadow state. Passing nil resets to an empty static state.
func (e *Engine) SetSnapshot(fn func(context.Context) (*Compiled, *Compiled)) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	if fn == nil {
		e.state.Store(&policyState{})
		return
	}
	e.state.Store(&policyState{resolve: fn})
}

// Swap installs a new active policy for every following call.
func (e *Engine) Swap(c *Compiled) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	prev := e.state.Load()
	var sh *Compiled
	if prev != nil && prev.resolve == nil {
		sh = prev.shadow
	}
	e.state.Store(&policyState{active: c, shadow: sh})
}

// SetShadow installs (or with nil removes) a shadow policy that is evaluated
// and compared but never enforced.
func (e *Engine) SetShadow(c *Compiled) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	prev := e.state.Load()
	var act *Compiled
	if prev != nil && prev.resolve == nil {
		act = prev.active
	}
	e.state.Store(&policyState{active: act, shadow: c})
}

// Snapshot selects the serving policy for the supplied request context.
func (e *Engine) Version() string {
	active, _ := e.snapshot(context.Background())
	if active == nil {
		return ""
	}
	return active.Version()
}

var (
	emptyStrings  = []string{}
	emptyScopeMap = map[string][]string{}
	emptyFactsMap = map[string]any{}
)

// Input is the OPA input document. Identity comes from the trusted principal.
func Input(call *broker.Call) map[string]any {
	facts := call.Facts
	if facts == nil {
		facts = emptyFactsMap
	}
	out := map[string]any{
		"subject": call.Principal.Subject, "agent": call.Principal.Agent, "session": call.Principal.SessionID,
		"systemRoles": orEmpty(call.Principal.SystemRoles), "roles": orEmpty(call.Principal.Roles),
		"allowedScopes": orEmptyScopeMap(call.Principal.AllowedScopes),
		"kind":          call.Kind,
		"tool":          call.Binding.Name,
		"access":        string(call.Binding.Access),
		"scope":         call.Binding.Scope,
		"scopeArg":      call.Binding.ScopeArg,
		"args":          call.Args,
		"facts":         facts,
		"time": call.Timestamp.UTC().
			Format(time.RFC3339Nano),
		"impact": call.Binding.Impact, "approval": call.Binding.Approval,
	}
	if chain, ok := facts["delegationChain"]; ok {
		out["delegationChain"] = chain
	}
	return out
}

func orEmpty(values []string) []string {
	if values == nil {
		return emptyStrings
	}
	return values
}

func orEmptyScopeMap(m map[string][]string) map[string][]string {
	if m == nil {
		return emptyScopeMap
	}
	for _, v := range m {
		if v == nil {
			out := make(map[string][]string, len(m))
			for k, val := range m {
				out[k] = orEmpty(val)
			}
			return out
		}
	}
	return m
}

// SetVetoes replaces the active veto guards in a race-free manner.
func (e *Engine) SetVetoes(vetoes []Veto) {
	e.vetoesMu.Lock()
	e.Vetoes = slices.Clone(vetoes)
	e.vetoesMu.Unlock()
}

func (e *Engine) currentVetoes() []Veto {
	e.vetoesMu.RLock()
	out := e.Vetoes
	e.vetoesMu.RUnlock()
	return out
}

func (e *Engine) Evaluate(ctx context.Context, call *broker.Call) (broker.Decision, error) {
	if call.Timestamp.IsZero() {
		call.Timestamp = time.Now()
	}
	input := Input(call)
	active, shadow := e.snapshot(ctx)
	decision, err := evaluate(ctx, active, input)
	if err == nil && decision.Kind != broker.DecisionDeny {
		for _, veto := range e.currentVetoes() {
			if !active.vetoEnabled(veto) {
				continue
			}
			if vetoErr := veto.Check(ctx, call.Binding.Name, input); vetoErr != nil {
				decision.Kind, decision.Reasons = broker.DecisionDeny, []string{vetoReason(veto)}
				break
			}
		}
	}
	if shadow != nil {
		e.queueShadow(ctx, shadowJob{
			compiled: shadow, input: input, active: decision,
			tool: call.Binding.Name, subject: call.Principal.Subject, traceID: call.TraceID,
		})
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
	if compiled == nil {
		return broker.Decision{
			Kind:    broker.DecisionDeny,
			Reasons: []string{broker.ReasonPolicyError},
		}, errors.New("no active policy")
	}
	denied := broker.Decision{
		Kind:          broker.DecisionDeny,
		PolicyVersion: compiled.Version(),
		Reasons:       []string{broker.ReasonPolicyError},
	}
	layers, err := compiled.layers(ctx, input)
	if err != nil {
		return denied, err
	}
	var docs []layerDecision
	for _, name := range builtinLayers {
		doc, err := parseLayer(layers[name])
		if err != nil {
			return denied, fmt.Errorf("layer %s: %w", name, err)
		}
		docs = append(docs, doc)
	}
	custom, _ := layers[layerCustom].(map[string]any)
	// A custom package that produced no decision (a typo in the rule name,
	// an undefined rule for this input) denies instead of being skipped.
	for _, name := range compiled.customs {
		if _, ok := custom[name]; !ok {
			return denied, fmt.Errorf("layer custom.%s: no decision", name)
		}
	}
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
			if err == nil {
				for _, role := range o.ApproverRoles {
					if !iam.IsSystemRole(role) {
						err = fmt.Errorf("approverRoles contains unknown system role %q", role)
						break
					}
				}
			}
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
				Reasons: []string{broker.ReasonPolicyError},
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
			//nolint:nilerr // obligation conflict fails closed as a deny decision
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
		out.Reasons = []string{"not_authorized"}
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
	if src.RedactProfile != "" {
		if dst.RedactProfile != "" && dst.RedactProfile != src.RedactProfile {
			return errors.New("conflicting redact profiles")
		}
		dst.RedactProfile = src.RedactProfile
	}
	dst.Pseudonymize = dst.Pseudonymize || src.Pseudonymize
	dst.MaxOutputBytes = minPositive(dst.MaxOutputBytes, src.MaxOutputBytes)
	dst.MaxOutputLines = minPositive(dst.MaxOutputLines, src.MaxOutputLines)
	for key, value := range src.ForcedArgs {
		if dst.ForcedArgs == nil {
			dst.ForcedArgs = map[string]any{}
		}
		if existing, ok := dst.ForcedArgs[key]; ok && !broker.SameValue(existing, value) {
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
					if !broker.SameValue(call.Args[key], value) {
						call.Decision.Kind = broker.DecisionDeny
						return nil, broker.Deny(broker.OutcomeRejected, "forced_args_changed", message)
					}
				}
			} else if len(forced) > 0 {
				args := maps.Clone(call.Args)
				if args == nil {
					args = make(map[string]any, len(forced))
				}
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

func (c *Compiled) vetoEnabled(veto Veto) bool {
	guard, ok := veto.(Guardrail)
	if !ok {
		return true
	}
	enabled, configured := c.guardrails[guard.ID()]
	return !configured || enabled
}

func vetoReason(veto Veto) string {
	if guard, ok := veto.(Guardrail); ok {
		return guard.ID()
	}
	return "plugin_policy_denied"
}

func (e *Engine) snapshot(ctx context.Context) (*Compiled, *Compiled) {
	st := e.state.Load()
	if st == nil {
		return nil, nil
	}
	if st.resolve != nil {
		return st.resolve(ctx)
	}
	return st.active, st.shadow
}
