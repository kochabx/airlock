package app

import (
	"context"
	"os"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/plugin"
	"github.com/kochabx/airlock/internal/policy"
)

// Policy assembly: OPA bundle, plugin policies and policy metrics.

// registerGauges exposes state that alerts watch: plans stuck in unknown
// and each MCP server's circuit breaker (0 closed, 1 half-open, 2 open).
func (gw *Gateway) registerGauges() error {
	meter := otel.Meter("airlock")
	unknown, err := meter.Int64ObservableGauge(
		"airlock.plans.unknown",
		metric.WithDescription("Plans whose execution outcome is unknown"),
	)
	if err != nil {
		return err
	}
	circuit, err := meter.Int64ObservableGauge(
		"airlock.upstream.circuit_state",
		metric.WithDescription("0 closed, 1 half-open, 2 open"),
	)
	if err != nil {
		return err
	}
	var (
		mu          sync.Mutex
		cachedAt    time.Time
		cachedCount int64
	)
	registration, err := meter.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		mu.Lock()
		if time.Since(cachedAt) >= 5*time.Second || cachedAt.IsZero() {
			if list, err := gw.Plans.List(ctx, plans.Filter{State: plans.Unknown, Limit: 200}); err == nil {
				cachedCount = int64(len(list))
				cachedAt = time.Now()
			}
		}
		count := cachedCount
		mu.Unlock()
		o.ObserveInt64(unknown, count)
		for name, source := range gw.rt().downstreams {
			states := map[broker.BreakerState]int64{broker.CircuitClosed: 0, broker.CircuitHalfOpen: 1, broker.CircuitOpen: 2}
			value := states[source.Breaker().State()]
			o.ObserveInt64(circuit, value, metric.WithAttributes(attribute.String("upstream", name)))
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
	tools := func() []string { return gw.rt().names() }
	initial, err := policy.Compile(ctx, tools(), policy.Source{})
	if err != nil {
		return err
	}
	gw.Policy = policy.NewEngine(initial)
	gw.Policy.Logger = gw.logger
	gw.stops = append(gw.stops, gw.Policy.Close)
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
		Engine: gw.Policy, Tools: tools, Directory: gw.cfg.Policy.Directory,
		BundleURL: gw.cfg.Policy.BundleURL, PublicKeyPEM: publicKey, MLDSAPublicKey: mldsaKey,
		ShadowDir: gw.cfg.Policy.ShadowDir, DecodeData: controlplane.Decode,
		ExtraModules: gw.customPolicyModules,
		Poll:         time.Duration(gw.cfg.Policy.PollSeconds) * time.Second, Logger: gw.logger,
	}
	gw.stops = append(gw.stops, gw.loader.Close)
	return gw.loader.Load(ctx)
}
