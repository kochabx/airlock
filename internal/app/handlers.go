package app

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/egress"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/plugin"
	"github.com/kochabx/airlock/internal/policy"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Pipeline callbacks: snapshot rebuild, binding lookup, credential leases,
// the terminal handler, dry runs and execution status.

// rebuild compiles the next runtime from the configuration files. Tools,
// resources, prompts, assets, policy, lock pins and backends reload without a
// restart; changed backends get new connectors while the old ones drain.
// Plugin changes still need a restart because hooks are separate processes.
func (gw *Gateway) rebuild(ctx context.Context) (*controlplane.Snapshot[*runtime], error) {
	baseStatic := gw.currentStaticCfg()
	details := controlplane.BuildDetails(ctx)
	var rawNext, next controlplane.Config
	if baseStatic.Path != "" {
		var err error
		rawNext, err = controlplane.LoadContext(ctx, baseStatic.Path)
		if err != nil {
			return nil, err
		}
		details.Changes = controlplane.Diff(baseStatic, rawNext)
		if err := controlplane.CheckChanges(details.Changes, nil); err != nil {
			return nil, err
		}
		next = rawNext
	} else {
		rawNext = baseStatic
		next = baseStatic
	}
	var bundle *policy.BundleCandidate
	if gw.loader.BundleURL != "" && controlplane.ShouldRefreshBundle(ctx) {
		var err error
		bundle, err = gw.loader.Fetch(ctx)
		if err != nil {
			return nil, fmt.Errorf("refresh policy bundle: %w", err)
		}
	}
	if err := gw.resolveUpstreamImages(ctx); err != nil {
		gw.logger.Warn("upstream image resolution pending", "error", err)
	}
	next, rev, err := gw.overlays.Apply(ctx, next, false)
	if err != nil {
		return nil, err
	}
	declared := next
	details.Changes = controlplane.Diff(*gw.rt().declaredCfg, next)
	details.Revisions = rev
	var revision string
	if len(next.Rules) > 0 || hasHydratableTool(next.Tools) {
		if gw.ToolReviews == nil {
			return nil, errors.New("adding exposure rules to a memory-store gateway requires a restart")
		}
		if revision, err = gw.expandFromStore(ctx, &next); err != nil {
			return nil, err
		}
	} else if gw.ToolReviews != nil {
		if revision, err = gw.ToolReviews.Revision(ctx); err != nil {
			return nil, err
		}
	}
	applied, nextPlugins, err := ApplyPlugins(next)
	if err != nil {
		return nil, err
	}
	prev := gw.rt()
	var (
		hooks        = prev.hooks
		postCall     = prev.postCall
		vetoes       = prev.vetoes
		hooksStarted bool
	)
	if !reflect.DeepEqual(prev.plugins, nextPlugins) {
		guards, err := plugin.CompilePolicies(ctx, nextPlugins)
		if err != nil {
			return nil, err
		}
		vetoes = guardsToVetoes(guards)
		hooks, postCall, err = startHooksFor(ctx, nextPlugins)
		if err != nil {
			return nil, err
		}
		hooksStarted = true
	}
	calls, assetDigest, err := gw.newControls(ctx, applied, postCall)
	if err != nil {
		if hooksStarted {
			for _, h := range hooks {
				h.Close()
			}
		}
		return nil, err
	}
	modules, err := gw.readCustomPolicyModules(ctx)
	if err != nil {
		if hooksStarted {
			for _, h := range hooks {
				h.Close()
			}
		}
		return nil, err
	}
	rt, err := gw.build(ctx, applied, nextPlugins, prev, rev[brokercp.DomainUpstreams])
	if err != nil {
		if hooksStarted {
			for _, h := range hooks {
				h.Close()
			}
		}
		return nil, err
	}
	rt.plugins, rt.hooks, rt.postCall, rt.vetoes, rt.hooksStarted = nextPlugins, hooks, postCall, vetoes, hooksStarted
	rt.policyModules = modules
	rt.declaredCfg, rt.assetDigest = &declared, assetDigest
	staticCopy := rawNext
	rt.calls, rt.staticCfg = calls, &staticCopy
	rt.revisions = rev
	if revision != "" {
		rt.revisions["reviews"] = revision
	}
	rt.bundle = bundle
	err = gw.compileRuntimePolicy(ctx, rt)
	details.Revisions = revisionsOf(rt)
	if err != nil {
		//nolint:contextcheck // Rolling back the Runner uses a bounded cleanup context.
		gw.discard(rt)
		return nil, err
	}
	if env := gw.protocolEnv.Load(); env != nil {
		if rt.protocols, err = gw.buildProtocols(*env, applied, gw.rt().effectiveCfg, gw.protocolSet(gw.rt())); err != nil {
			//nolint:contextcheck // Rolling back the Runner uses a bounded cleanup context.
			gw.discard(rt)
			return nil, err
		}
	}
	version, err := generationVersion(rt)
	if err != nil {
		//nolint:contextcheck // Rolling back the Runner uses a bounded cleanup context.
		gw.discard(rt)
		return nil, err
	}
	return &controlplane.Snapshot[*runtime]{Value: rt, Version: version, Loaded: time.Now()}, nil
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
		return next(context.WithValue(ctx, callRuntimeKey{}, gw.rt()), call)
	}
}

func (gw *Gateway) cacheReads(next broker.Handler) broker.Handler {
	return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
		return gw.callRuntime(ctx).readCache.Do(ctx, call, next)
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
				CredentialRef string
			}{target, target.SecretRef}, json.Deterministic(true))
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
		source, ok := rt.downstreams[call.Binding.Connector]
		switch {
		case !ok:
			return broker.Reject(broker.OutcomeRejected, "backend is not connected")
		case call.Executing:
			result, err = source.Execute(ctx, call, lease)
		default:
			result, err = source.Invoke(ctx, call, lease)
		}
		return err
	})
	if broker.Outcome(result, err) == broker.OutcomeSchemaPaused {
		gw.logger.Warn("downstream tool paused after schema drift", "tool", call.Binding.Name)
	}
	return result, err
}

func (gw *Gateway) dryRun(ctx context.Context, call *broker.Call) (string, error) {
	source, ok := gw.callRuntime(ctx).downstreams[call.Binding.Connector]
	var runner broker.DryRunner
	if ok {
		runner, ok = any(source).(broker.DryRunner)
	}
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
	result, err := gw.callRuntime(ctx).calls.egress.Process(ctx, call, &broker.Result{Content: []string{preview}})
	if err != nil {
		return "", err
	}
	return result.Text, nil
}

// status asks the connector that ran a plan how its execution ended.
func (gw *Gateway) status(ctx context.Context, plan plans.Plan) (plans.State, error) {
	rt := gw.rt()
	source, ok := rt.downstreams[plan.Connector]
	b, found := rt.lookup(exports.KindTool, plan.Tool)
	if !ok || !found || b.Meta.StatusTool == "" || plan.ExecutionID == "" {
		return "", errors.New("execution status unavailable")
	}
	state, err := source.StatusVia(ctx, b.Meta.StatusTool, plan.ExecutionID)
	return plans.State(state), err
}

func (gw *Gateway) promptArguments(b broker.BindingMeta) []*mcp.PromptArgument {
	if p, ok := gw.rt().prompts[b.Name]; ok {
		return p.Arguments
	}
	return nil
}
