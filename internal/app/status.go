package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"os"
	"slices"
	"sync"
	"time"

	"airlock/internal/connector"
)

// UpstreamStatus is one downstream as `airlock status` shows it.
type UpstreamStatus struct {
	Name      string `json:"name"`
	Transport string `json:"transport"`
	// Healthy: the server answered an MCP ping within the probe timeout.
	Healthy bool   `json:"healthy"`
	Error   string `json:"error,omitempty"`
	// Circuit is the breaker state: closed, open or half_open.
	Circuit string `json:"circuit"`
	// DriftPaused: a descriptor drift paused every tool of the server.
	DriftPaused bool `json:"driftPaused"`
	Pins        int  `json:"pins"`
	// Stderr is the scrubbed tail of a stdio upstream's stderr (last 100
	// lines), with counts of lines dropped by the rate limit or cut.
	Stderr *connector.StderrSnapshot `json:"stderr,omitempty"`
}

// Status is the gateway's read-only runtime state.
type Status struct {
	// Environment is the gateway's configured environment (production,
	// staging...), shown as the console's environment badge.
	Environment   string           `json:"environment"`
	ConfigVersion string           `json:"configVersion"`
	Loaded        time.Time        `json:"loaded"`
	PolicyVersion string           `json:"policyVersion"`
	LockFile      string           `json:"lockFile,omitempty"`
	LockSHA256    string           `json:"lockSha256,omitempty"`
	Upstreams     []UpstreamStatus `json:"upstreams"`
}

const statusProbeTimeout = 3 * time.Second

// Status probes every upstream in parallel. Probes never change pins, drift
// marks or breaker state beyond what a normal ping does.
func (gw *Gateway) Status(ctx context.Context) Status {
	snapshot := gw.Plane.Current()
	rt := snapshot.Value
	out := Status{Environment: gw.cfg.Environment, ConfigVersion: snapshot.Version, Loaded: snapshot.Loaded, PolicyVersion: gw.Policy.Version(), Upstreams: []UpstreamStatus{}}
	if len(gw.cfg.Rules) > 0 {
		out.LockFile = gw.cfg.ExportsLockFile
		if raw, err := os.ReadFile(gw.cfg.ExportsLockFile); err == nil {
			sum := sha256.Sum256(raw)
			out.LockSHA256 = hex.EncodeToString(sum[:])
		}
	}
	names := slices.Sorted(maps.Keys(rt.downstreams))
	out.Upstreams = make([]UpstreamStatus, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		source := rt.downstreams[name]
		out.Upstreams[i] = UpstreamStatus{Name: name, Transport: source.Settings.Transport, Circuit: string(source.Breaker().State()),
			DriftPaused: source.Paused(), Pins: len(source.Pins())}
		if tail, ok := source.Stderr(); ok {
			out.Upstreams[i].Stderr = &tail
		}
		wg.Go(func() {
			probe, cancel := context.WithTimeout(ctx, statusProbeTimeout)
			defer cancel()
			if err := source.Health(probe); err != nil {
				out.Upstreams[i].Error = "unreachable"
				if probe.Err() != nil {
					out.Upstreams[i].Error = "timeout"
				}
				return
			}
			out.Upstreams[i].Healthy = true
		})
	}
	wg.Wait()
	return out
}
