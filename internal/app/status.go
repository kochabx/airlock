package app

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/connector"
)

// UpstreamStatus is one downstream as `airlock status` shows it.
type UpstreamStatus struct {
	Name      string `json:"name"`
	Transport string `json:"transport"`
	// Healthy: the server answered an MCP ping within the probe timeout.
	Healthy bool   `json:"healthy"`
	Error   string `json:"error,omitempty"`
	Detail  string `json:"detail,omitempty"`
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
	ConfigVersion string    `json:"configVersion"`
	Loaded        time.Time `json:"loaded"`
	PolicyVersion string    `json:"policyVersion"`
	// ToolReviews counts rule-matched downstream descriptors by review state.
	ToolReviews map[string]int   `json:"toolReviews,omitempty"`
	Upstreams   []UpstreamStatus `json:"upstreams"`
}

const statusProbeTimeout = 3 * time.Second

// Status probes every upstream in parallel. Probes never change pins, drift
// marks or breaker state beyond what a normal ping does.
func (gw *Gateway) Status(ctx context.Context) Status {
	snapshot := gw.Plane.Current()
	rt := snapshot.Value
	out := Status{
		ConfigVersion: snapshot.Version,
		Loaded:        snapshot.Loaded,
		PolicyVersion: gw.Policy.Version(),
		Upstreams:     []UpstreamStatus{},
	}
	if gw.ToolReviews != nil {
		if reviews, err := gw.ToolReviews.List(ctx, ""); err == nil {
			out.ToolReviews = map[string]int{}
			for _, r := range reviews {
				out.ToolReviews[string(r.State)]++
			}
		}
	}
	names := slices.Sorted(maps.Keys(rt.downstreams))
	out.Upstreams = make([]UpstreamStatus, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		source := rt.downstreams[name]
		out.Upstreams[i] = UpstreamStatus{
			Name:        name,
			Transport:   source.Settings.Transport,
			Circuit:     string(source.Breaker().State()),
			DriftPaused: source.Paused(),
			Pins:        len(source.Pins()),
		}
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
				out.Upstreams[i].Detail = sanitizeStatusError(err)
				return
			}
			out.Upstreams[i].Healthy = true
		})
	}
	wg.Wait()
	return out
}

func sanitizeStatusError(err error) string {
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 512 {
		return s[:512] + "…"
	}
	return s
}
