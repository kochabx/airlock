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
	"github.com/kochabx/airlock/internal/egress"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/controlplane/manage"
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
		status, _ := rc.Status(ctx)
		missing := false
		var workloads []brokercp.RunnerWorkload
		for _, name := range slices.Sorted(maps.Keys(byBackend)) {
			u := applied.Upstreams[name]
			if u.Transport == broker.TransportStdio && u.Container != nil {
				if _, running := status[name]; !running {
					missing = true
				}
				w := brokercp.RunnerWorkload{
					Name:         name,
					Image:        u.Container.Image,
					PinnedDigest: u.PinnedDigest,
					Args:         u.Container.Args,
					Network:      u.Container.Network,
					MemoryMB:     u.Container.MemoryMB,
					CPUs:         u.Container.CPUs,
					PidsLimit:    u.Container.PidsLimit,
					Port:         u.Container.Port,
					Path:         u.Container.Path,
					Env:          u.Container.Env,
				}
				w.SpecHash = manage.HashWorkloadSpec(w)
				workloads = append(workloads, w)
			}
		}
		if missing && len(workloads) > 0 {
			_ = rc.Reconcile(ctx, 0, workloads)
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
func rulesByUpstream(rules []controlplane.Rule) map[string][]controlplane.Rule {
	out := map[string][]controlplane.Rule{}
	for _, r := range rules {
		for _, server := range r.Upstreams() {
			out[server] = append(out[server], r)
		}
	}
	return out
}

// newRunnerAwareMCP builds a short-lived connector for CLI commands (check, pin, dev).
func newRunnerAwareMCP(cfg controlplane.Config, name string, settings controlplane.Upstream, rc brokercp.RunnerClient) *connector.MCP {
	u := upstreamSettings(settings)
	var tok string
	if settings.Transport == broker.TransportStdio && rc != nil {
		u.Endpoint = rc.Endpoint() + "/mcp/" + name
		u.AllowPrivateNetwork = true
		if cfg.Runtime != nil && cfg.Runtime.TLS != nil {
			u.TLS = &connector.TLS{CAFile: cfg.Runtime.TLS.CAFile, CertFile: cfg.Runtime.TLS.CertFile, KeyFile: cfg.Runtime.TLS.KeyFile}
		} else if cfg.TLS != nil && strings.HasPrefix(u.Endpoint, "https://") {
			u.TLS = &connector.TLS{CAFile: cfg.TLS.CAFile, CertFile: cfg.TLS.CertFile, KeyFile: cfg.TLS.KeyFile}
		}
		if t := rc.Token(); t != "" {
			u.StoreSecret = "runner"
			tok = t
		}
	}
	source := connector.NewMCP(u)
	if tok != "" {
		source.Secrets = staticSecretProvider(tok)
	}
	return source
}

// discoverUpstream starts a short-lived connection to one downstream and
// returns the fingerprinted descriptors its rules match.
func discoverUpstream(ctx context.Context, cfg controlplane.Config, name string, settings controlplane.Upstream, rules []controlplane.Rule, rc brokercp.RunnerClient) ([]controlplane.ReviewedTool, error) {
	if settings.Transport == broker.TransportStdio && settings.Container != nil && rc == nil {
		if c, rerr := defaultRunnerClient(cfg); rerr == nil && c != nil {
			rc = c
			defer func() { _ = rc.Close() }()
		}
	}
	source := newRunnerAwareMCP(cfg, name, settings, rc)
	start, cancel := context.WithTimeout(ctx, startupTimeout)
	descriptors, err := func() ([]broker.Descriptor, error) {
		if err := source.Start(start); err != nil {
			return nil, err
		}
		return source.Descriptors(start)
	}()
	cancel()
	_ = source.Stop()
	if err != nil {
		return nil, err
	}
	var tools []controlplane.ReviewedTool
	for _, d := range descriptors {
		if !slices.ContainsFunc(rules, func(r controlplane.Rule) bool { return r.Matches(d.Name) }) {
			continue
		}
		sum, err := broker.Fingerprint(d)
		if err != nil {
			return nil, err
		}
		tools = append(tools, controlplane.ReviewedTool{
			Name:         d.Name,
			Description:  d.Description,
			Annotations:  d.Annotations,
			InputSchema:  d.InputSchema,
			OutputSchema: d.OutputSchema,
			SHA256:       sum,
		})
	}
	return tools, nil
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
			if signals := descriptorSignals(t.Descriptor()); len(signals) > 0 {
				out = append(out, Poisoned{Upstream: name, Tool: t.Name, Signals: signals})
			}
		}
	}
	return out
}

func descriptorSignals(d broker.Descriptor) []string {
	texts := []string{d.Description}
	for _, v := range []any{d.Annotations, d.InputSchema, d.OutputSchema} {
		texts = collectStrings(v, texts)
	}
	return egress.DetectInjection(strings.Join(texts, "\n"))
}

func collectStrings(v any, out []string) []string {
	switch v := v.(type) {
	case string:
		out = append(out, v)
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			out = collectStrings(v[k], out)
		}
	case []any:
		for _, e := range v {
			out = collectStrings(e, out)
		}
	}
	return out
}
