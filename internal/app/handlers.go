package app

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"time"

	"airlock/internal/approval"
	"airlock/internal/broker"
	"airlock/internal/connector"
	"airlock/internal/controlplane"
	"airlock/internal/egress"
	"airlock/internal/exports"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Pipeline callbacks: snapshot rebuild, binding lookup, credential leases,
// the terminal handler, dry runs and execution status.

// rebuild compiles the next runtime from the configuration files. Tools,
// resources, prompts, assets, policy, lock pins and backends reload without a
// restart; changed backends get new connectors while the old ones drain.
// Plugin changes still need a restart because hooks are separate processes.
func (gw *Gateway) rebuild(ctx context.Context) (*controlplane.Snapshot[*runtime], error) {
	if gw.cfg.Path == "" {
		return nil, errors.New("configuration was not loaded from a file")
	}
	next, err := controlplane.Load(gw.cfg.Path)
	if err != nil {
		return nil, err
	}
	// Composites reload; every other agent setting shapes the server built at start.
	nextAgent, currentAgent := next.Agent, gw.cfg.Agent
	nextAgent.Calls.Composites, currentAgent.Calls.Composites = nil, nil
	if !reflect.DeepEqual(nextAgent, currentAgent) {
		return nil, errors.New("agent settings other than calls.composites require a restart")
	}
	if !reflect.DeepEqual(next.Plugins, gw.cfg.Plugins) {
		return nil, errors.New("plugin changes require a restart")
	}
	if !reflect.DeepEqual(next.Secrets, gw.cfg.Secrets) || !reflect.DeepEqual(next.OIDC, gw.cfg.OIDC) {
		return nil, errors.New("credential provider or OIDC changes require a restart")
	}
	if !reflect.DeepEqual(next.Approval.AlwaysReviewSubjects, gw.cfg.Approval.AlwaysReviewSubjects) ||
		next.Approval.ReviewURL != gw.cfg.Approval.ReviewURL || next.Approval.AutoExecute != gw.cfg.Approval.AutoExecute {
		return nil, errors.New("approval workflow changes require a restart")
	}
	if len(next.Rules) > 0 {
		if gw.ToolReviews == nil {
			return nil, errors.New("adding exposure rules to a memory-store gateway requires a restart")
		}
		if err := gw.expandFromStore(ctx, &next); err != nil {
			return nil, err
		}
	}
	applied, _, err := ApplyPlugins(next)
	if err != nil {
		return nil, err
	}
	rt, err := gw.build(ctx, applied, gw.plugins, gw.rt())
	if err != nil {
		return nil, err
	}
	rt.config = &next
	return &controlplane.Snapshot[*runtime]{Value: rt, Version: rt.catalog.Version(), Loaded: time.Now()}, nil
}

func (gw *Gateway) limits(ctx context.Context, kind, name string) egress.Limits {
	b, _ := gw.callRuntime(ctx).lookup(kind, name)
	return egress.Limits{
		MaxBytes:  b.Limits.MaxBytes,
		MaxLines:  b.Limits.MaxLines,
		MaxTokens: b.Limits.MaxTokens,
		Fields:    b.Limits.RedactFields,
	}
}

type callRuntimeKey struct{}

func (gw *Gateway) pinRuntime(next broker.Handler) broker.Handler {
	return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
		if call.Principal.AccountKind == broker.AccountKindService {
			call.Principal.Environment = gw.cfg.Environment
		}
		return next(context.WithValue(ctx, callRuntimeKey{}, gw.rt()), call)
	}
}

func (gw *Gateway) cacheReads(next broker.Handler) broker.Handler {
	return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
		if result, ok := broker.ReadResult(ctx, call); ok {
			return result, nil
		}
		return gw.callRuntime(ctx).readCache.Middleware()(next)(ctx, call)
	}
}

func (gw *Gateway) toolRate(ctx context.Context, name string) int {
	b, _ := gw.callRuntime(ctx).lookup(exports.KindTool, name)
	return b.Limits.Rate
}

// callControl returns the binding's prebuilt execution control: one map read,
// no allocation, and controls of old runtimes are collected with them.
func (gw *Gateway) callControl(ctx context.Context, name string) *connector.Control {
	if c, ok := gw.callRuntime(ctx).controls[name]; ok {
		return c.Control
	}
	return nil
}

// revalidate checks arguments again after policy forced some of them.
func (gw *Gateway) revalidate(ctx context.Context, call *broker.Call) error {
	b, ok := gw.callRuntime(ctx).lookup(call.Kind, call.Binding.Name)
	if !ok {
		return errors.New("binding disappeared")
	}
	return b.Validate(call.Args)
}

func (gw *Gateway) callRuntime(ctx context.Context) *runtime {
	if rt, ok := ctx.Value(callRuntimeKey{}).(*runtime); ok {
		return rt
	}
	return gw.rt()
}

func (gw *Gateway) secretRef(ctx context.Context, call *broker.Call) string {
	if call.Binding.SecretRef != "" {
		return call.Binding.SecretRef
	}
	return gw.callRuntime(ctx).upstreams[call.Binding.Connector].SecretRef
}

// withLease acquires the call's credentials for the duration of f only.
func (gw *Gateway) withLease(ctx context.Context, call *broker.Call, f func(broker.SecretLease) error) error {
	lease, err := gw.Secrets.Lease(ctx, call.Principal, gw.secretRef(ctx, call))
	if err != nil {
		return &broker.Rejection{
			Outcome: broker.OutcomeRejected,
			Reason:  "secret_unavailable",
			Message: "credentials for this backend are unavailable",
			Err:     err,
		}
	}
	defer func() {
		if err := lease.Release(context.WithoutCancel(ctx)); err != nil {
			gw.logger.Warn("secret lease release failed", "ref", lease.Ref)
		}
	}()
	return f(lease.SecretLease)
}

func (gw *Gateway) bindServiceTarget(next broker.Handler) broker.Handler {
	return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
		if call.Principal.AccountKind == broker.AccountKindService && call.Access == broker.AccessWrite {
			target := gw.callRuntime(ctx).upstreams[call.Binding.Connector]
			data, err := json.Marshal(struct {
				Upstream      controlplane.Upstream
				CredentialEnv string
				Environment   string
			}{target, target.Secret.Env(), call.Environment()}, json.Deterministic(true))
			if err != nil {
				return nil, fmt.Errorf("fingerprint approval target: %w", err)
			}
			call.TargetFingerprint = fmt.Sprintf("%x", sha256.Sum256(data))
		}
		return next(ctx, call)
	}
}

func (gw *Gateway) terminal(ctx context.Context, call *broker.Call) (*broker.Result, error) {
	var result *broker.Result
	rt := gw.callRuntime(ctx)
	err := gw.withLease(ctx, call, func(lease broker.SecretLease) error {
		var err error
		if call.Executing {
			w, ok := rt.writers[call.Binding.Connector]
			if !ok {
				return broker.Reject(broker.OutcomeRejected, "backend cannot execute writes")
			}
			result, err = w.Execute(ctx, call, lease)
		} else {
			r, ok := rt.readers[call.Binding.Connector]
			if !ok {
				return broker.Reject(broker.OutcomeRejected, "backend cannot serve reads")
			}
			result, err = r.Invoke(ctx, call, lease)
		}
		return err
	})
	if broker.Outcome(result, err) == broker.OutcomeSchemaPaused {
		gw.logger.Warn("downstream tool paused after schema drift", "tool", call.Binding.Name)
	}
	return result, err
}

func (gw *Gateway) dryRun(ctx context.Context, call *broker.Call) (string, error) {
	runner, ok := gw.callRuntime(ctx).writers[call.Binding.Connector].(broker.DryRunner)
	if !ok {
		return "", errors.New("backend cannot preview changes")
	}
	var preview string
	err := gw.withLease(ctx, call, func(lease broker.SecretLease) error {
		var err error
		preview, err = runner.DryRun(ctx, call, lease)
		return err
	})
	if err != nil {
		return "", err
	}
	// The preview comes from the downstream: redact it like any output
	// before approvers or the agent see it.
	result, err := gw.egress.Process(ctx, call, &broker.Result{Content: []string{preview}})
	if err != nil {
		return "", err
	}
	data, _ := result.Data.(map[string]any)
	text, _ := data["data"].(string)
	return text, nil
}

// status asks the connector that ran a plan how its execution ended.
func (gw *Gateway) status(ctx context.Context, plan approval.Plan) (approval.State, error) {
	rt := gw.rt()
	if source, ok := rt.writers[plan.Connector].(*connector.MCP); ok {
		b, found := rt.lookup(exports.KindTool, plan.Tool)
		if !found || b.Meta.StatusTool == "" || plan.ExecutionID == "" {
			return "", errors.New("execution status unavailable")
		}
		state, err := source.StatusVia(ctx, b.Meta.StatusTool, plan.ExecutionID)
		return approval.State(state), err
	}
	checker, ok := rt.writers[plan.Connector].(broker.StatusChecker)
	if !ok || plan.ExecutionID == "" {
		return "", errors.New("execution status unavailable")
	}
	state, err := checker.Status(ctx, plan.ExecutionID)
	return approval.State(state), err
}

func (gw *Gateway) promptArguments(b broker.BindingMeta) []*mcp.PromptArgument {
	if p, ok := gw.rt().prompts[b.Name]; ok {
		return p.Arguments
	}
	return nil
}
