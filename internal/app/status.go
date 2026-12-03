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
)

// ServerStatus is one downstream as `airlock status` shows it.
type ServerStatus struct {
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
}

// Status is the gateway's read-only runtime state.
type Status struct {
	ConfigVersion string         `json:"configVersion"`
	Loaded        time.Time      `json:"loaded"`
	PolicyVersion string         `json:"policyVersion"`
	LockFile      string         `json:"lockFile,omitempty"`
	LockSHA256    string         `json:"lockSha256,omitempty"`
	Servers       []ServerStatus `json:"servers"`
}

const statusProbeTimeout = 3 * time.Second

// Status probes every server in parallel. Probes never change pins, drift
// marks or breaker state beyond what a normal ping does.
func (gw *Gateway) Status(ctx context.Context) Status {
	snapshot := gw.Plane.Current()
	rt := snapshot.Value
	out := Status{ConfigVersion: snapshot.Version, Loaded: snapshot.Loaded, PolicyVersion: gw.Policy.Version(), Servers: []ServerStatus{}}
	if len(gw.cfg.Rules) > 0 {
		out.LockFile = gw.cfg.CapabilitiesLockFile
		if raw, err := os.ReadFile(gw.cfg.CapabilitiesLockFile); err == nil {
			sum := sha256.Sum256(raw)
			out.LockSHA256 = hex.EncodeToString(sum[:])
		}
	}
	names := slices.Sorted(maps.Keys(rt.downstreams))
	out.Servers = make([]ServerStatus, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		source := rt.downstreams[name]
		out.Servers[i] = ServerStatus{Name: name, Transport: source.Settings.Transport, Circuit: string(source.Breaker().State()),
			DriftPaused: source.Paused(), Pins: len(source.Pins())}
		wg.Go(func() {
			probe, cancel := context.WithTimeout(ctx, statusProbeTimeout)
			defer cancel()
			if err := source.Health(probe); err != nil {
				out.Servers[i].Error = "unreachable"
				if probe.Err() != nil {
					out.Servers[i].Error = "timeout"
				}
				return
			}
			out.Servers[i].Healthy = true
		})
	}
	wg.Wait()
	return out
}
