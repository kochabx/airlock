package app

import (
	"context"
	"errors"
	"reflect"
	"time"

	"airlock/internal/approval"
	"airlock/internal/broker"
	"airlock/internal/capability"
	"airlock/internal/connector"
	"airlock/internal/controlplane"
	"airlock/internal/egress"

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
	if !reflect.DeepEqual(next.Plugins, gw.cfg.Plugins) {
		return nil, errors.New("plugin changes require a restart")
	}
	applied, _, err := ApplyPlugins(next)
	if err != nil {
		return nil, err
	}
	rt, err := gw.build(ctx, applied, gw.plugins, gw.rt())
	if err != nil {
		return nil, err
	}
	return &controlplane.Snapshot[*runtime]{Value: rt, Version: rt.catalog.Version(), Loaded: time.Now()}, nil
}

func (gw *Gateway) lookup(kind, name string) (capability.Binding, bool) {
	return gw.rt().lookup(kind, name)
}

func (gw *Gateway) limits(kind, name string) egress.Limits {
	b, _ := gw.lookup(kind, name)
	return egress.Limits{MaxBytes: b.Limits.MaxBytes, MaxLines: b.Limits.MaxLines, MaxTokens: b.Limits.MaxTokens, Fields: b.Limits.RedactFields}
}

func (gw *Gateway) toolRate(name string) int {
	b, _ := gw.lookup(capability.KindTool, name)
	return b.Limits.Rate
}

// control returns the binding's prebuilt execution control: one map read,
// no allocation, and controls of old runtimes are collected with them.
func (gw *Gateway) control(name string) *connector.Control {
	if c, ok := gw.rt().controls[name]; ok {
		return c.Control
	}
	return nil
}

// revalidate checks arguments again after policy forced some of them.
func (gw *Gateway) revalidate(call *broker.Call) error {
	b, ok := gw.lookup(call.Kind, call.Binding.Name)
	if !ok {
		return errors.New("binding disappeared")
	}
	return b.Validate(call.Args)
}

func (gw *Gateway) secretRef(call *broker.Call) string {
	if call.Binding.SecretRef != "" {
		return call.Binding.SecretRef
	}
	return gw.rt().servers[call.Binding.Connector].SecretRef
}

// withLease acquires the call's credentials for the duration of f only.
func (gw *Gateway) withLease(ctx context.Context, call *broker.Call, f func(broker.SecretLease) error) error {
	lease, err := gw.Secrets.Lease(ctx, call.Principal, gw.secretRef(call))
	if err != nil {
		return &broker.Rejection{Outcome: "rejected", Reason: "secret_unavailable", Message: "credentials for this backend are unavailable", Err: err}
	}
	defer func() {
		if err := lease.Release(context.WithoutCancel(ctx)); err != nil {
			gw.logger.Warn("secret lease release failed", "ref", lease.Ref)
		}
	}()
	return f(lease.SecretLease)
}

func (gw *Gateway) terminal(ctx context.Context, call *broker.Call) (*broker.Result, error) {
	var result *broker.Result
	rt := gw.rt()
	err := gw.withLease(ctx, call, func(lease broker.SecretLease) error {
		var err error
		if call.Executing {
			w, ok := rt.writers[call.Binding.Connector]
			if !ok {
				return broker.Reject("rejected", "backend cannot execute writes")
			}
			result, err = w.Execute(ctx, call, lease)
		} else {
			r, ok := rt.readers[call.Binding.Connector]
			if !ok {
				return broker.Reject("rejected", "backend cannot serve reads")
			}
			result, err = r.Invoke(ctx, call, lease)
		}
		return err
	})
	if broker.Outcome(result, err) == "schema_paused" {
		gw.logger.Warn("downstream tool paused after schema drift", "tool", call.Binding.Name)
	}
	return result, err
}

func (gw *Gateway) dryRun(ctx context.Context, call *broker.Call) (string, error) {
	runner, ok := gw.rt().writers[call.Binding.Connector].(broker.DryRunner)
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
	if source, ok := gw.rt().writers[plan.Connector].(*connector.MCP); ok {
		b, found := gw.lookup(capability.KindTool, plan.Tool)
		if !found || b.Meta.StatusTool == "" || plan.ExecutionID == "" {
			return "", errors.New("execution status unavailable")
		}
		state, err := source.StatusVia(ctx, b.Meta.StatusTool, plan.ExecutionID)
		return approval.State(state), err
	}
	checker, ok := gw.rt().writers[plan.Connector].(broker.StatusChecker)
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
