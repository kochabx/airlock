package app

import (
	"context"
	"net/http"
	"os"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/controlplane/plugin"
	"github.com/kochabx/airlock/internal/dataplane/policy"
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
	gw.addStop(func() { _ = registration.Unregister() })
	return nil
}

// setupPolicy loads the initial bundle and compiles the layered policy.
func (gw *Gateway) setupPolicy(ctx context.Context, plugins []plugin.Loaded, client *http.Client) error {
	guards, err := plugin.CompilePolicies(ctx, plugins)
	if err != nil {
		return err
	}
	gw.Policy = policy.NewEngine(nil)
	gw.Policy.Logger = gw.logger
	gw.addStop(gw.Policy.Close)
	vetoes := guardsToVetoes(guards)
	gw.Policy.SetVetoes(vetoes)
	gw.rt().vetoes = vetoes
	gw.Policy.SetSnapshot(func(ctx context.Context) (*policy.Compiled, *policy.Compiled) {
		rt := gw.callRuntime(ctx)
		return rt.policy, rt.shadow
	})
	publicKey, mldsaKey, err := loadPolicyKeys(gw.effectiveConfig().Policy)
	if err != nil {
		return err
	}
	gw.loader = &policy.Loader{
		ReadFile:  controlplane.ReadFile,
		Client:    client,
		Directory: gw.effectiveConfig().Policy.Directory,
		BundleURL: gw.effectiveConfig().Policy.BundleURL, PublicKeyPEM: publicKey, MLDSAPublicKey: mldsaKey,
		ShadowDir: gw.effectiveConfig().Policy.ShadowDir, DecodeData: controlplane.Decode,
		ExtraModules: gw.customPolicyModules,
	}
	gw.addStop(gw.loader.Close)
	if _, err := gw.loader.Refresh(ctx); err != nil {
		return err
	}
	return gw.compileRuntimePolicy(ctx, gw.rt())
}

func (gw *Gateway) compileRuntimePolicy(ctx context.Context, rt *runtime) error {
	options := manage.PolicyCompileOptions(*rt.effectiveCfg)
	vetoes := rt.vetoes
	if vetoes == nil && gw.Policy != nil {
		vetoes = gw.Policy.Vetoes
	}
	for _, veto := range vetoes {
		if guard, ok := veto.(policy.Guardrail); ok {
			options = append(options, policy.WithRegisteredGuardrails(guard))
		}
	}
	var err error
	var bundle string
	rt.policy, rt.shadow, bundle, err = gw.loader.CompileCandidate(
		context.WithValue(ctx, policyModulesKey{}, rt.policyModules), rt.bundle, rt.names(), options...)
	if bundle != "" {
		rt.revisions["bundle"] = bundle
	}
	return err
}

// LoadPolicyKeys reads the configured policy bundle verification keys.
func LoadPolicyKeys(cfg controlplane.Policy) (publicKey, mldsaKey string, err error) {
	return loadPolicyKeys(cfg)
}

func loadPolicyKeys(cfg controlplane.Policy) (publicKey, mldsaKey string, err error) {
	for _, key := range []struct {
		path  string
		value *string
	}{
		{cfg.PublicKeyFile, &publicKey}, {cfg.MLDSAPublicKeyFile, &mldsaKey},
	} {
		if key.path == "" {
			continue
		}
		raw, err := os.ReadFile(key.path)
		if err != nil {
			return "", "", err
		}
		*key.value = string(raw)
	}
	return publicKey, mldsaKey, nil
}

func guardsToVetoes(guards []plugin.Guard) []policy.Veto {
	out := make([]policy.Veto, 0, len(guards))
	for _, g := range guards {
		out = append(out, g)
	}
	return out
}
