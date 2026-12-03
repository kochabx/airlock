package app

import (
	"context"
	"os"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"airlock/internal/approval"
	"airlock/internal/capability"
	"airlock/internal/connector"
	"airlock/internal/controlplane"
	"airlock/internal/plugin"
	"airlock/internal/policy"
)

// Policy assembly: OPA bundle, plugin policies and policy metrics.

// registerGauges exposes state that alerts watch: plans stuck in unknown
// and each MCP server's circuit breaker (0 closed, 1 half-open, 2 open).
func (gw *Gateway) registerGauges() error {
	meter := otel.Meter("airlock")
	unknown, err := meter.Int64ObservableGauge("airlock.plans.unknown", metric.WithDescription("Plans whose execution outcome is unknown"))
	if err != nil {
		return err
	}
	circuit, err := meter.Int64ObservableGauge("airlock.server.circuit_state", metric.WithDescription("0 closed, 1 half-open, 2 open"))
	if err != nil {
		return err
	}
	registration, err := meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		if plans, err := gw.Plans.List(approval.Filter{State: approval.Unknown, Limit: 200}); err == nil {
			o.ObserveInt64(unknown, int64(len(plans)))
		}
		for name, source := range gw.rt().downstreams {
			value := map[connector.BreakerState]int64{connector.Closed: 0, connector.HalfOpen: 1, connector.Open: 2}[source.Breaker().State()]
			o.ObserveInt64(circuit, value, metric.WithAttributes(attribute.String("server", name)))
		}
		return nil
	}, unknown, circuit)
	if err != nil {
		return err
	}
	gw.stops = append(gw.stops, func() { _ = registration.Unregister() })
	return nil
}

// setupPolicy compiles the layered policy and starts bundle polling.
func (gw *Gateway) setupPolicy(ctx context.Context, plugins []plugin.Loaded) error {
	guards, err := plugin.CompilePolicies(ctx, plugins)
	if err != nil {
		return err
	}
	tools := func() []string {
		var names []string
		for _, kind := range []string{capability.KindTool, capability.KindResource, capability.KindPrompt} {
			for _, b := range gw.rt().catalog.Bindings(kind) {
				names = append(names, b.Meta.Name)
			}
		}
		return names
	}
	initial, err := policy.Compile(ctx, tools(), gw.cfg.Namespaces, policy.Source{})
	if err != nil {
		return err
	}
	gw.Policy = policy.NewEngine(initial)
	gw.Policy.Logger = gw.logger
	for _, guard := range guards {
		gw.Policy.Vetoes = append(gw.Policy.Vetoes, guard)
	}
	publicKey := ""
	if gw.cfg.Policy.PublicKeyFile != "" {
		raw, err := os.ReadFile(gw.cfg.Policy.PublicKeyFile)
		if err != nil {
			return err
		}
		publicKey = string(raw)
	}
	mldsaKey := ""
	if gw.cfg.Policy.MLDSAPublicKeyFile != "" {
		raw, err := os.ReadFile(gw.cfg.Policy.MLDSAPublicKeyFile)
		if err != nil {
			return err
		}
		mldsaKey = string(raw)
	}
	gw.loader = &policy.Loader{
		Engine: gw.Policy, Tools: tools, Namespaces: gw.cfg.Namespaces, Directory: gw.cfg.Policy.Directory,
		BundleURL: gw.cfg.Policy.BundleURL, PublicKeyPEM: publicKey, MLDSAPublicKey: mldsaKey, ShadowDir: gw.cfg.Policy.ShadowDir, DecodeData: controlplane.Decode,
		Poll: time.Duration(gw.cfg.Policy.PollSeconds) * time.Second, Logger: gw.logger,
	}
	return gw.loader.Load(ctx)
}
