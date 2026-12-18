package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/plugin"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sync/errgroup"
)

// runtime is one immutable generation of the data plane: the catalog plus
// the connectors and execution controls that serve it. Reloads build a new
// runtime and swap it atomically; the hot path only reads maps.
type runtime struct {
	catalog     *exports.Catalog
	readCache   connector.ReadCache
	upstreams   map[string]controlplane.Upstream // settings each connector was built from
	downstreams map[string]*connector.MCP        // serves reads and writes per upstream
	controls    map[string]*control              // by binding name
	prompts     map[string]*mcp.Prompt
	pins        map[string]map[string]string // MCP backend -> tool -> fingerprint
	// calls are the reloadable call controls (inventory, egress, limits).
	calls *callControls
	// config is the configuration this runtime serves (before plugins), so
	// tool review follows what is live, never a reload that failed.
	config *controlplane.Config
	// revision is the approved-set revision the catalog was expanded from;
	// it is committed only once this runtime is live.
	revision        string
	upstreamsRev    string
	exportsRev      string
	rolesRev        string
	governanceRev   string
	staticCfg       *controlplane.Config
	policyModules   runtimePolicyModules
	runnerWorkloads []brokercp.RunnerWorkload
	runnerRevision  int64
	// started are backends this generation created; retired are backends of
	// the previous generation it no longer uses.
	started, retired []string
	previous         *runtime
	// protocols is the A2A/LLM set built for this generation (nil before
	// the HTTP server exists); it goes live with the runtime.
	protocols *protocols
	// buildMu guards the maps above while build starts upstreams in parallel.
	buildMu sync.Mutex
}

// addDownstream records a backend during build; started marks one this
// generation created.
func (rt *runtime) addDownstream(name string, source *connector.MCP, started bool) {
	rt.buildMu.Lock()
	defer rt.buildMu.Unlock()
	rt.downstreams[name] = source
	if started {
		rt.started = append(rt.started, name)
	}
}

type control struct {
	limits exports.Limits
	*connector.Control
}

func (rt *runtime) lookup(kind, name string) (exports.Binding, bool) {
	return rt.catalog.Lookup(kind, name)
}

// names lists capability names in a stable order for policy compilation.
func (rt *runtime) names() []string {
	var names []string
	for _, b := range rt.bindings() {
		names = append(names, b.Meta.Name)
	}
	if rt.config != nil {
		if rt.config.A2A != nil {
			for name := range rt.config.A2A.Agents {
				names = append(names, name)
			}
		}
		if rt.config.LLM != nil {
			for name := range rt.config.LLM.Routes {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names
}

func (rt *runtime) bindings() []exports.Binding {
	var out []exports.Binding
	for _, kind := range []string{exports.KindTool, exports.KindResource, exports.KindPrompt} {
		out = append(out, rt.catalog.Bindings(kind)...)
	}
	return out
}

// stopUpstream closes one backend's connectors.
func (rt *runtime) stopUpstream(name string) error {
	var errs []error
	if d, ok := rt.downstreams[name]; ok {
		if err := d.Stop(); !errors.Is(err, io.EOF) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// build assembles a runtime for cfg. Servers whose settings did not change
// keep their live connectors; new or changed ones are started and verified.
// On error, everything this call started is stopped again.
func (gw *Gateway) build(
	ctx context.Context,
	cfg controlplane.Config,
	plugins []plugin.Loaded,
	prev *runtime,
	upstreamsRev string,
) (_ *runtime, err error) {
	catalog, err := compileCatalog(cfg)
	if err != nil {
		return nil, err
	}
	// rt is a local so `return nil, err` cannot hide it from the cleanup.
	rt := &runtime{
		catalog:     catalog,
		upstreams:   map[string]controlplane.Upstream{},
		downstreams: map[string]*connector.MCP{},
		controls:    map[string]*control{},
		prompts:     map[string]*mcp.Prompt{},
		pins:        map[string]map[string]string{}, previous: prev,
	}
	rt.readCache.Observe = observeResponses(cfg)
	rt.readCache.TTL = func(name string) int {
		b, _ := rt.lookup(exports.KindTool, name)
		return b.Limits.CacheSeconds
	}
	defer func() {
		if err != nil {
			for _, name := range rt.started {
				if stopErr := rt.stopUpstream(name); stopErr != nil {
					gw.logger.Warn("upstream not stopped after failed build", "upstream", name, "error", stopErr)
				}
			}
		}
	}()
	pluginBackends, used := collectPluginBackends(plugins)
	bindings := rt.bindings()
	if err := collectRuntimePins(rt, bindings, used); err != nil {
		return nil, err
	}
	watched := gw.collectWatchedUpstreams(cfg, used)
	// Check network upstreams before changing Runner workloads.
	if err := gw.startOrReuseUpstreams(ctx, cfg, rt, prev, pluginBackends, bindings, used, watched, false); err != nil {
		return nil, err
	}
	if gw.runner != nil && (hasContainerUpstream(cfg.Upstreams) || (prev != nil && len(prev.runnerWorkloads) > 0)) {
		rt.runnerWorkloads, err = gw.runnerWorkloads(ctx, cfg, pluginBackends)
		if err != nil {
			return nil, err
		}
		rt.runnerRevision, _ = strconv.ParseInt(upstreamsRev, 10, 64)
		reconcile := func(ctx context.Context) error {
			return gw.runner.Reconcile(ctx, rt.runnerRevision, rt.runnerWorkloads)
		}
		if prev == nil {
			err = retryStartup(ctx, transientRunnerStartup, reconcile)
		} else {
			err = reconcile(ctx)
			defer func() {
				// A Runner may have accepted a replacement before a later
				// step failed. Restore the last serving workload definitions.
				if err != nil {
					gw.restoreRunner(rt)
				}
			}()
		}
		if err != nil {
			return nil, fmt.Errorf("reconcile runner: %w", err)
		}
	}
	if err := gw.startOrReuseUpstreams(ctx, cfg, rt, prev, pluginBackends, bindings, used, watched, true); err != nil {
		return nil, err
	}
	retireRemovedUpstreams(rt, prev)
	assignRuntimeControls(rt, prev, bindings)
	if err := rt.validate(); err != nil {
		return nil, err
	}
	return rt, nil
}

func hasContainerUpstream(upstreams map[string]controlplane.Upstream) bool {
	for _, u := range upstreams {
		if u.Transport == broker.TransportStdio && u.Container != nil {
			return true
		}
	}
	return false
}

func collectPluginBackends(plugins []plugin.Loaded) (map[string]plugin.Loaded, map[string]bool) {
	pluginBackends := map[string]plugin.Loaded{}
	used := map[string]bool{}
	for _, p := range plugins {
		if p.Spec.Upstream != nil {
			pluginBackends[p.Metadata.Name] = p
			used[p.Metadata.Name] = true
		}
	}
	return pluginBackends, used
}

func collectRuntimePins(rt *runtime, bindings []exports.Binding, used map[string]bool) error {
	for _, b := range bindings {
		// A routed binding pins the same descriptor on every target server.
		for _, server := range b.Upstreams() {
			used[server] = true
			if b.PinnedSHA256 == "" {
				continue
			}
			if rt.pins[server] == nil {
				rt.pins[server] = map[string]string{}
			}
			if pin := rt.pins[server][b.DownstreamID]; pin != "" && pin != b.PinnedSHA256 {
				return fmt.Errorf("conflicting schema pins for %s/%s", server, b.DownstreamID)
			}
			rt.pins[server][b.DownstreamID] = b.PinnedSHA256
		}
	}
	return nil
}

// collectWatchedUpstreams records enabled servers without an exported binding yet;
// they connect without failing build so their tools can be discovered for review.
func (gw *Gateway) collectWatchedUpstreams(cfg controlplane.Config, used map[string]bool) map[string]bool {
	watched := map[string]bool{}
	for _, server := range slices.Sorted(maps.Keys(cfg.Upstreams)) {
		if !used[server] {
			watched[server], used[server] = true, true
		}
	}
	return watched
}

func (gw *Gateway) startOrReuseUpstreams(
	ctx context.Context,
	cfg controlplane.Config,
	rt, prev *runtime,
	pluginBackends map[string]plugin.Loaded,
	bindings []exports.Binding,
	used, watched map[string]bool,
	stdio bool,
) error {
	for _, name := range slices.Sorted(maps.Keys(used)) {
		rt.upstreams[name] = cfg.Upstreams[name]
	}
	var group errgroup.Group
	for _, name := range slices.Sorted(maps.Keys(used)) {
		settings := rt.upstreams[name]
		if (settings.Transport == broker.TransportStdio) != stdio {
			continue
		}
		group.Go(func() error {
			if prev != nil && reflect.DeepEqual(prev.upstreams[name], settings) && prev.downstreams[name] != nil {
				if err := gw.reuse(ctx, rt, prev, name, bindings); err != nil {
					return fmt.Errorf("upstream %q: %w", name, err)
				}
				return nil
			}
			if watched[name] {
				gw.watchMCP(ctx, rt, name, settings, pluginBackends)
				return nil
			}
			if err := gw.startMCP(ctx, rt, name, settings, pluginBackends, bindings, prev == nil); err != nil {
				return fmt.Errorf("upstream %q: %w", name, err)
			}
			return nil
		})
	}
	err := group.Wait()
	slices.Sort(rt.started)
	return err
}

func retireRemovedUpstreams(rt, prev *runtime) {
	if prev == nil {
		return
	}
	for name := range prev.upstreams {
		if _, kept := rt.upstreams[name]; !kept || slices.Contains(rt.started, name) {
			rt.retired = append(rt.retired, name)
		}
	}
}

func assignRuntimeControls(rt, prev *runtime, bindings []exports.Binding) {
	for _, b := range bindings {
		if prev != nil {
			if c, ok := prev.controls[b.Meta.Name]; ok && reflect.DeepEqual(c.limits, b.Limits) {
				rt.controls[b.Meta.Name] = c
				continue
			}
		}
		rt.controls[b.Meta.Name] = &control{
			limits:  b.Limits,
			Control: connector.NewControl(b.Limits.Timeout, b.Limits.Retries, b.Limits.Concurrency, b.Limits.Rate),
		}
	}
}

// reuse carries a live backend into the next runtime. New pins for an MCP
// backend are checked against the downstream now and applied on swap.
func (gw *Gateway) reuse(ctx context.Context, rt, prev *runtime, name string, bindings []exports.Binding) error {
	source, ok := prev.downstreams[name]
	if !ok {
		return nil
	}
	rt.addDownstream(name, source, false)
	if want := rt.pins[name]; !maps.Equal(want, source.Pins()) {
		check, cancel := context.WithTimeout(ctx, startupTimeout)
		defer cancel()
		current, err := source.Fingerprints(check)
		if err != nil {
			return fmt.Errorf("verify new pins: %w", err)
		}
		for tool, pin := range want {
			if current[tool] != pin {
				return fmt.Errorf(
					"pin for %s does not match the live downstream descriptor; run `airlock exports sync` and review the change",
					tool,
				)
			}
		}
	}
	return gw.discoverPrompts(ctx, rt, name, source, bindings)
}

// startMCP connects to one MCP server and verifies its pinned descriptors.
func (gw *Gateway) startMCP(
	ctx context.Context,
	rt *runtime,
	name string,
	settings controlplane.Upstream,
	pluginBackends map[string]plugin.Loaded,
	bindings []exports.Binding,
	waitForRunner bool,
) error {
	startup, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	var source *connector.MCP
	var tools map[string]bool
	var hashes map[string]string
	connect := func(ctx context.Context) error {
		source = gw.newMCP(name, settings, pluginBackends)
		maps.Copy(source.SchemaPins, rt.pins[name])
		if err := source.Start(ctx); err != nil {
			_ = source.Stop()
			return fmt.Errorf("start: %w", err)
		}
		// Inventory verifies pins on the same session that will serve calls.
		var err error
		tools, hashes, err = source.Inventory(ctx)
		if err != nil {
			_ = source.Stop()
			return fmt.Errorf("discover: %w", err)
		}
		return nil
	}
	if waitForRunner && settings.Transport == broker.TransportStdio {
		if err := retryStartup(ctx, transientRunnerStartup, connect); err != nil {
			return err
		}
		// Drift checks get their usual per-operation deadline after retries.
		cancel()
		startup, cancel = context.WithTimeout(ctx, startupTimeout)
		defer cancel()
	} else if err := connect(startup); err != nil {
		return err
	}
	rt.addDownstream(name, source, true)
	for tool := range source.SchemaPins {
		gw.logger.Info("downstream descriptor recorded", "upstream", name, "tool", tool, "sha256", hashes[tool])
	}
	if source.Paused() {
		gw.logger.Warn("upstream paused at startup: a downstream descriptor differs from the approved one", "upstream", name)
	}
	for _, b := range bindings {
		if slices.Contains(b.Upstreams(), name) && b.Meta.Kind == exports.KindTool && !tools[b.DownstreamID] {
			if source.Paused() {
				continue // a pinned tool that disappeared is drift too: paused above
			}
			return fmt.Errorf("downstream tool %q missing", b.DownstreamID)
		}
	}
	// Drift another replica saw against these pins pauses this server too.
	if err := source.AdoptDrift(startup); err != nil {
		return fmt.Errorf("drift marks: %w", err)
	}
	return gw.discoverPrompts(ctx, rt, name, source, bindings)
}

// newMCP builds the connector for one MCP server. Discovery uses the serving runtime’s exposure rules.
func (gw *Gateway) newMCP(name string, settings controlplane.Upstream, pluginBackends map[string]plugin.Loaded) *connector.MCP {
	u := upstreamSettings(settings)
	var runnerToken string
	if settings.Transport == broker.TransportStdio && gw.runner != nil {
		u.Endpoint = gw.runner.Endpoint() + "/mcp/" + name
		u.AllowPrivateNetwork = true
		if gw.cfg.Runtime != nil && gw.cfg.Runtime.TLS != nil {
			u.TLS = &connector.TLS{
				CAFile:   gw.cfg.Runtime.TLS.CAFile,
				CertFile: gw.cfg.Runtime.TLS.CertFile,
				KeyFile:  gw.cfg.Runtime.TLS.KeyFile,
			}
		} else if gw.cfg.TLS != nil && strings.HasPrefix(u.Endpoint, "https://") {
			u.TLS = &connector.TLS{
				CAFile:   gw.cfg.TLS.CAFile,
				CertFile: gw.cfg.TLS.CertFile,
				KeyFile:  gw.cfg.TLS.KeyFile,
			}
		}
		if tok := gw.runner.Token(); tok != "" {
			u.StoreSecret = "runner"
			runnerToken = tok
		}
	}
	var storedSecret connector.SecretProvider
	if u.FromDB && u.Transport == broker.TransportHTTP {
		if target, ok := strings.CutPrefix(u.SecretRef, "store:"); ok {
			owner, key, _ := strings.Cut(target, "#")
			if owner == name {
				u.StoreSecret = key
				if u.StoreSecret == "" {
					u.StoreSecret = "token"
				}
				resolve := gw.storeSecretProvider()
				storedSecret = secretProviderFunc(func(key string) (string, error) {
					ctx, cancel := context.WithTimeout(context.Background(), statusProbeTimeout)
					defer cancel()
					return resolve(ctx, name, key)
				})
			}
		}
	}
	source := connector.NewMCP(u)
	source.OnDrift = gw.driftAlert(name)
	if gw.ToolReviews != nil {
		source.Discover = gw.scanTools(name, source)
	}
	source.Name, source.Drift = name, gw.drift
	// stdio stderr is scrubbed with the default egress DLP before it is
	// logged or kept for `airlock status`.
	source.Logger = gw.logger
	if runnerToken != "" {
		source.Secrets = staticSecretProvider(runnerToken)
	} else if storedSecret != nil {
		source.Secrets = storedSecret
	} else if p, ok := pluginBackends[name]; ok {
		source.Secrets = p.Secrets
	}
	source.SchemaPins = map[string]string{}
	return source
}

type secretProviderFunc func(string) (string, error)

func (f secretProviderFunc) Get(key string) (string, error) { return f(key) }

type staticSecretProvider string

func (s staticSecretProvider) Get(string) (string, error) { return string(s), nil }

// watchMCP connects to an enabled server that has no exported binding yet so
// its tools can be discovered. A server that cannot be reached is retried by the
// discovery worker.
func (gw *Gateway) watchMCP(
	ctx context.Context,
	rt *runtime,
	name string,
	settings controlplane.Upstream,
	pluginBackends map[string]plugin.Loaded,
) {
	source := gw.newMCP(name, settings, pluginBackends)
	startup, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	if err := source.Start(startup); err != nil {
		gw.logger.Warn("upstream unreachable; its tools are recorded once it answers", "upstream", name, "error", err)
		// Publication schedules discovery, including retries for this upstream.

	}
	rt.addDownstream(name, source, true)
}

func (gw *Gateway) discoverPrompts(
	ctx context.Context,
	rt *runtime,
	name string,
	source *connector.MCP,
	bindings []exports.Binding,
) error {
	var prompts map[string]*mcp.Prompt
	for _, b := range bindings {
		if b.ConnectorID != name || b.Meta.Kind != exports.KindPrompt {
			continue
		}
		if prompts == nil {
			list, cancel := context.WithTimeout(ctx, startupTimeout)
			var err error
			prompts, err = source.Prompts(list)
			cancel()
			if err != nil {
				return fmt.Errorf("list prompts: %w", err)
			}
		}
		prompt, ok := prompts[b.DownstreamID]
		if !ok {
			return fmt.Errorf("downstream prompt %q missing", b.DownstreamID)
		}
		rt.buildMu.Lock()
		rt.prompts[b.Meta.Name] = prompt
		rt.buildMu.Unlock()
	}
	return nil
}

// validate checks that every binding has a server able to serve it.
func (rt *runtime) validate() error {
	for _, kind := range []string{exports.KindTool, exports.KindResource, exports.KindPrompt} {
		for _, b := range rt.catalog.Bindings(kind) {
			meta := b.Meta
			source, ok := rt.downstreams[meta.Connector]
			if !ok {
				return fmt.Errorf("upstream %q for %s %q is not running", meta.Connector, kind, b.Meta.Name)
			}
			if err := source.CheckBinding(meta); err != nil {
				return err
			}
		}
	}
	return nil
}

// activate runs after a runtime goes live: reused MCP backends adopt new
// pins, and backends the runtime no longer uses drain and then stop.
func (gw *Gateway) activate(rt *runtime) {
	if rt.governanceRev != "" {
		gw.governanceRev.Store(rt.governanceRev)
	}
	if rt.staticCfg != nil {
		gw.staticCfgPtr.Store(rt.staticCfg)
	}
	gw.swapProtocols(rt)
	for name, source := range rt.downstreams {
		if want := rt.pins[name]; !maps.Equal(want, source.Pins()) && !slices.Contains(rt.started, name) {
			source.SetPins(maps.Clone(want))
			ctx, cancel := context.WithTimeout(context.Background(), startupTimeout)
			if err := source.AdoptDrift(ctx); err != nil {
				// Fail closed: without the shared marks, pause until resumed.
				source.PauseUpstream()
				gw.logger.Warn("drift marks unavailable; upstream paused", "upstream", name, "error", err)
			}
			cancel()
			gw.logger.Info("downstream pins updated", "upstream", name)
		}
	}
	prev := rt.previous
	rt.previous = nil
	if prev == nil {
		return
	}
	for _, name := range rt.retired {
		grace := max(time.Duration(prev.upstreams[name].Timeout)*time.Second+drainSlack, drainMinimum)
		gw.drain(func() { _ = prev.stopUpstream(name) }, grace)
		gw.logger.Info("backend draining", "upstream", name, "grace", grace)
	}
}

// restoreRunner uses the failed generation's revision so the Runner accepts
// the recovery unless a replica has already submitted a newer generation.
func (gw *Gateway) restoreRunner(rt *runtime) {
	if gw.runner == nil || rt.previous == nil || (len(rt.runnerWorkloads) == 0 && len(rt.previous.runnerWorkloads) == 0) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), shortTimeout)
	defer cancel()
	if err := gw.runner.Reconcile(ctx, rt.runnerRevision, rt.previous.runnerWorkloads); err != nil {
		gw.logger.Warn("restore previous runner workloads failed", "error", err)
	}
}

// discard stops what a runtime that never went live started.
func (gw *Gateway) discard(rt *runtime) {
	defer gw.restoreRunner(rt)
	rt.protocols.closeUnshared(gw.protocols.Load())
	for _, name := range rt.started {
		_ = rt.stopUpstream(name)
	}
}

// drain stops a retired backend after its in-flight calls had time to
// finish, or at Close, whichever comes first.
// A finished drain removes itself, so retired runtimes are not kept alive.
func (gw *Gateway) drain(stop func(), grace time.Duration) {
	var once sync.Once
	gw.drainMu.Lock()
	defer gw.drainMu.Unlock()
	if gw.draining == nil {
		gw.draining = map[uint64]func(){}
	}
	gw.drainSeq++
	id := gw.drainSeq
	run := func() {
		once.Do(stop)
		gw.drainMu.Lock()
		delete(gw.draining, id)
		gw.drainMu.Unlock()
	}
	timer := time.AfterFunc(grace, run)
	gw.draining[id] = func() { timer.Stop(); once.Do(stop) }
}
