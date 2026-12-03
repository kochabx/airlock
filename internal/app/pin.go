package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"airlock/internal/broker"
	"slices"

	"airlock/internal/capability"
	"airlock/internal/connector"
	"airlock/internal/controlplane"
)

// Pin is the current fingerprint of one downstream tool descriptor.
type Pin struct {
	Tool, Server, Downstream, SHA256, Configured string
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
	byBackend := map[string][]capability.Binding{}
	for _, b := range catalog.Bindings(capability.KindTool) {
		for _, server := range b.Servers() {
			byBackend[server] = append(byBackend[server], b)
		}
	}
	var pins []Pin
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(byBackend)) {
		source := connector.NewMCP(serverSettings(applied.Servers[name]))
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
			errs = append(errs, fmt.Errorf("server %s: %w", name, err))
			continue
		}
		for _, b := range byBackend[name] {
			pins = append(pins, Pin{Tool: b.Meta.Name, Server: name, Downstream: b.DownstreamID, SHA256: hashes[b.DownstreamID], Configured: b.PinnedSHA256})
		}
	}
	return pins, errors.Join(errs...)
}

// SyncLock connects to every backend that rules reference and builds a lock
// of the downstream tools the rules match, with fresh fingerprints.
func SyncLock(ctx context.Context, cfg controlplane.Config) (*controlplane.Lock, error) {
	lock := &controlplane.Lock{Version: controlplane.LockVersion, Servers: map[string]controlplane.LockedServer{}}
	byBackend := map[string][]controlplane.Rule{}
	for _, r := range cfg.Rules {
		for _, server := range r.Servers() {
			byBackend[server] = append(byBackend[server], r)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(byBackend)) {
		settings := cfg.Servers[name]
		source := connector.NewMCP(serverSettings(settings))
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
			return nil, fmt.Errorf("server %q: %w", name, err)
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
			tools = append(tools, controlplane.LockedTool{Name: d.Name, Description: d.Description, Annotations: d.Annotations, InputSchema: d.InputSchema, OutputSchema: d.OutputSchema, SHA256: sum})
		}
		lock.Servers[name] = controlplane.LockedServer{Tools: tools}
	}
	return lock, nil
}
