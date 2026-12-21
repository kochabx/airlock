package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/secrets"
)

// Pin is the current fingerprint of one downstream tool descriptor.
type Pin struct {
	Tool, Upstream, Downstream, SHA256, Configured string
}

// Fingerprints connects to every MCP backend and fingerprints the
// descriptors behind the configured tools, for review before pinning.
func Fingerprints(ctx context.Context, cfg controlplane.Config) ([]Pin, error) {
	applied, _, err := ApplyPlugins(cfg)
	if err != nil {
		return nil, err
	}
	catalog, err := compileCatalog(applied)
	if err != nil {
		return nil, err
	}
	byBackend := map[string][]exports.Binding{}
	for _, b := range catalog.Bindings(exports.KindTool) {
		for _, server := range b.Upstreams() {
			byBackend[server] = append(byBackend[server], b)
		}
	}
	rc, rerr := defaultRunnerClient(applied)
	if rerr == nil && rc != nil {
		defer func() { _ = rc.Close() }()
		if err := manage.PrepareRunnerDiscovery(ctx, applied, slices.Sorted(maps.Keys(byBackend)), rc); err != nil {
			return nil, err
		}
	}
	var pins []Pin
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(byBackend)) {
		source := newRunnerAwareMCP(applied, name, applied.Upstreams[name], rc)
		source.SchemaPins = map[string]string{}
		for _, b := range byBackend[name] {
			source.SchemaPins[b.DownstreamID] = "unpinned"
		}
		start, cancel := context.WithTimeout(ctx, startupTimeout)
		hashes, err := func() (map[string]string, error) {
			if err := source.Start(start); err != nil {
				return nil, err
			}
			return source.SchemaHashes(start)
		}()
		cancel()
		_ = source.Stop()
		if err != nil {
			errs = append(errs, fmt.Errorf("upstream %s: %w", name, err))
			continue
		}
		for _, b := range byBackend[name] {
			pins = append(
				pins,
				Pin{
					Tool:       b.Meta.Name,
					Upstream:   name,
					Downstream: b.DownstreamID,
					SHA256:     hashes[b.DownstreamID],
					Configured: b.PinnedSHA256,
				},
			)
		}
	}
	return pins, errors.Join(errs...)
}

// rulesByUpstream groups exposure rules by every upstream they target.
// newRunnerAwareMCP builds a short-lived connector for CLI commands (check, pin, dev).
func newRunnerAwareMCP(cfg controlplane.Config, name string, settings controlplane.Upstream, rc brokercp.RunnerClient) *connector.MCP {
	u, tok := runnerMCPSettings(cfg, name, settings, rc)
	source := connector.NewMCP(u)
	if tok != "" {
		source.ResolveCredential = fixedCredential(tok)
	} else {
		env := &secrets.Broker{Env: cfg.Secrets.Env, Reserved: cfg.SecretEnvNames()}
		source.ResolveCredential = environmentCredential(env)
	}
	return source
}

// runnerMCPSettings applies the Runner endpoint, TLS and authentication to MCP settings.
func runnerMCPSettings(cfg controlplane.Config, name string, settings controlplane.Upstream,
	rc brokercp.RunnerClient) (connector.Upstream, string) {
	u := upstreamSettings(settings)
	var tok string
	if settings.Transport == broker.TransportStdio && rc != nil {
		u.Endpoint = rc.Endpoint() + "/mcp/" + name

		if cfg.Runtime != nil && cfg.Runtime.TLS != nil {
			u.TLS = cfg.Runtime.TLS
		} else if cfg.TLS != nil && strings.HasPrefix(u.Endpoint, "https://") {
			u.TLS = cfg.TLS
		}
		if t := rc.Token(); t != "" {
			u.StoreSecret = "runner"
			tok = t
		}
	}
	return u, tok
}

// Poisoned names a reviewed tool whose descriptor reads like instructions to
// the model rather than documentation.
type Poisoned struct {
	Upstream, Tool string
	Signals        []string
}

// ScanDescriptors runs the prompt-injection detector over every descriptor:
// the description plus every string inside annotations and schemas. The
// fingerprint pins a descriptor's shape; this looks at what it says.
func ScanDescriptors(set *controlplane.ReviewedSet) []Poisoned {
	if set == nil {
		return nil
	}
	var out []Poisoned
	for _, name := range slices.Sorted(maps.Keys(set.Upstreams)) {
		for _, t := range set.Upstreams[name].Tools {
			if signals := manage.DescriptorSignals(t.Descriptor); len(signals) > 0 {
				out = append(out, Poisoned{Upstream: name, Tool: t.Name, Signals: signals})
			}
		}
	}
	return out
}
