package app

import (
	"airlock/internal/broker"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"airlock/internal/connector"
	"airlock/internal/controlplane"
	"airlock/internal/egress"
	"airlock/internal/exports"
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
	var pins []Pin
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(byBackend)) {
		source := connector.NewMCP(upstreamSettings(applied.Upstreams[name]))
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

// SyncLock connects to every backend that rules reference and builds a lock
// of the downstream tools the rules match, with fresh fingerprints.
func SyncLock(ctx context.Context, cfg controlplane.Config) (*controlplane.Lock, error) {
	lock := &controlplane.Lock{Version: controlplane.LockVersion, Upstreams: map[string]controlplane.LockedUpstream{}}
	byBackend := map[string][]controlplane.Rule{}
	for _, r := range cfg.Rules {
		for _, server := range r.Upstreams() {
			byBackend[server] = append(byBackend[server], r)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(byBackend)) {
		settings := cfg.Upstreams[name]
		source := connector.NewMCP(upstreamSettings(settings))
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
			return nil, fmt.Errorf("upstream %q: %w", name, err)
		}
		var tools []controlplane.LockedTool
		for _, d := range descriptors {
			if !slices.ContainsFunc(byBackend[name], func(r controlplane.Rule) bool { return r.Matches(d.Name) }) {
				continue
			}
			sum, err := broker.Fingerprint(d)
			if err != nil {
				return nil, err
			}
			tools = append(
				tools,
				controlplane.LockedTool{
					Name:         d.Name,
					Description:  d.Description,
					Annotations:  d.Annotations,
					InputSchema:  d.InputSchema,
					OutputSchema: d.OutputSchema,
					SHA256:       sum,
				},
			)
		}
		lock.Upstreams[name] = controlplane.LockedUpstream{Tools: tools}
	}
	return lock, nil
}

// Poisoned names a locked tool whose descriptor reads like instructions to
// the model rather than documentation.
type Poisoned struct {
	Upstream, Tool string
	Signals        []string
}

// ScanLock runs the prompt-injection detector over every locked descriptor:
// the description plus every string inside annotations and schemas. The
// lock pins a descriptor's shape; this looks at what it says.
func ScanLock(lock *controlplane.Lock) []Poisoned {
	if lock == nil {
		return nil
	}
	var out []Poisoned
	for _, name := range slices.Sorted(maps.Keys(lock.Upstreams)) {
		for _, t := range lock.Upstreams[name].Tools {
			texts := []string{t.Description}
			for _, v := range []any{t.Annotations, t.InputSchema, t.OutputSchema} {
				texts = collectStrings(v, texts)
			}
			if signals := egress.DetectInjection(strings.Join(texts, "\n")); len(signals) > 0 {
				out = append(out, Poisoned{Upstream: name, Tool: t.Name, Signals: signals})
			}
		}
	}
	return out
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
