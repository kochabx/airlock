package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/connector"
)

// UpstreamStatus is one downstream as `airlock status` shows it.
type UpstreamStatus struct {
	Name      string `json:"name"`
	Transport string `json:"transport"`
	Source    string `json:"source,omitempty"`
	// Healthy: the server answered an MCP ping within the probe timeout.
	Healthy bool   `json:"healthy"`
	Error   string `json:"error,omitempty"`
	Detail  string `json:"detail,omitempty"`
	// Circuit is the breaker state: closed, open or half_open.
	Circuit string `json:"circuit"`
	// DriftPaused: a descriptor drift paused every tool of the server.
	DriftPaused bool   `json:"driftPaused"`
	Pins        int    `json:"pins"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// Runtime reports containerd execution state for stdio upstreams.
	Runtime *controlplane.UpstreamRuntimeState `json:"runtime,omitempty"`
	// Stderr is the scrubbed tail of a stdio upstream's stderr (last 100
	// lines), with counts of lines dropped by the rate limit or cut.
	Stderr *connector.StderrSnapshot `json:"stderr,omitempty"`
}

// Status is the gateway's read-only runtime state.
type Status struct {
	ConfigVersion  string         `json:"configVersion"`
	Loaded         time.Time      `json:"loaded"`
	PolicyVersion  string         `json:"policyVersion"`
	SecurityFields map[string]any `json:"securityFields"`
	// ToolReviews counts rule-matched downstream descriptors by review state.
	ToolReviews map[string]int          `json:"toolReviews,omitempty"`
	Upstreams   []UpstreamStatus        `json:"upstreams"`
	Sync        controlplane.SyncStatus `json:"sync"`
}

const statusProbeTimeout = 3 * time.Second

type cachedUpstreamHealth struct {
	healthy bool
	err     string
	detail  string
}

type statusHealthCache struct {
	mu     sync.Mutex
	at     time.Time
	byName map[string]cachedUpstreamHealth
}

// Status probes every upstream in parallel. Probes never change pins, drift
// marks or breaker state beyond what a normal ping does.
func (gw *Gateway) Status(ctx context.Context) Status {
	return gw.statusWithMaxAge(ctx, 0)
}

// CachedStatus returns runtime status, reusing health probe results when
// they are newer than maxAge so streaming viewers do not flood upstreams with pings.
func (gw *Gateway) CachedStatus(ctx context.Context, maxAge time.Duration) Status {
	return gw.statusWithMaxAge(ctx, maxAge)
}

func (gw *Gateway) statusWithMaxAge(ctx context.Context, maxAge time.Duration) Status {
	snapshot := gw.Plane.Current()
	rt := snapshot.Value
	out := Status{
		ConfigVersion:  snapshot.Version,
		Loaded:         snapshot.Loaded,
		PolicyVersion:  rt.policy.Version(),
		SecurityFields: gw.securityFields(rt),
		Sync:           gw.syncStatus(ctx),
		Upstreams:      []UpstreamStatus{},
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
	var runnerStates map[string]controlplane.UpstreamRuntimeState
	if gw.runner != nil {
		runnerStates, _ = gw.runner.Status(ctx)
	}
	needProbe := maxAge == 0
	var cached map[string]cachedUpstreamHealth
	if !needProbe {
		gw.statusCache.mu.Lock()
		switch {
		case maxAge < 0:
			// Negative maximum age requests cached status only.
		case gw.statusCache.at.IsZero() || time.Since(gw.statusCache.at) >= maxAge:
			needProbe = true
		default:
			for _, name := range names {
				if _, ok := gw.statusCache.byName[name]; !ok {
					needProbe = true
					break
				}
			}
		}
		if !needProbe {
			cached = maps.Clone(gw.statusCache.byName)
		}
		gw.statusCache.mu.Unlock()
	}

	var wg sync.WaitGroup
	for i, name := range names {
		source := rt.downstreams[name]
		src := controlplane.SourceYAML
		if u, ok := rt.upstreams[name]; ok && u.Source != "" {
			src = u.Source
		}
		pins := source.Pins()
		out.Upstreams[i] = UpstreamStatus{
			Name:        name,
			Transport:   source.Settings.Transport,
			Source:      src,
			Circuit:     string(source.Breaker().State()),
			DriftPaused: source.Paused(),
			Pins:        len(pins),
			Fingerprint: upstreamFingerprint(pins),
		}
		gw.upstreamRuntimeStatus(ctx, name, source, runnerStates[name], &out.Upstreams[i])
		if !needProbe {
			h := cached[name]
			out.Upstreams[i].Healthy = h.healthy
			out.Upstreams[i].Error = h.err
			out.Upstreams[i].Detail = h.detail
			continue
		}
		wg.Go(func() {
			if source.Settings.Transport == broker.TransportStdio && gw.runner != nil {
				if st, ok := runnerStates[name]; ok && st.Phase != "" && st.Phase != "ready" {
					out.Upstreams[i].Error = st.Phase
					//nolint:contextcheck // Runner diagnostics are scrubbed locally.
					out.Upstreams[i].Detail = sanitizeStatusMessage(gw.scrubLine(runtimeStatusDetail(st)))
					return
				}
			}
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
	if needProbe {
		next := make(map[string]cachedUpstreamHealth, len(out.Upstreams))
		for _, u := range out.Upstreams {
			next[u.Name] = cachedUpstreamHealth{healthy: u.Healthy, err: u.Error, detail: u.Detail}
		}
		gw.statusCache.mu.Lock()
		gw.statusCache.byName = next
		gw.statusCache.at = time.Now()
		gw.statusCache.mu.Unlock()
	}
	return out
}

func (gw *Gateway) upstreamRuntimeStatus(
	ctx context.Context, name string, source *connector.MCP, runnerState controlplane.UpstreamRuntimeState, out *UpstreamStatus,
) {
	if source.Settings.Transport == broker.TransportStdio && gw.runner != nil {
		if st := runnerState; st.Phase != "" {
			//nolint:contextcheck // Runner diagnostics are scrubbed locally.
			st.LastError = gw.scrubLine(st.LastError)
			out.Runtime = &st
		} else if st := source.RuntimeState(); st.Phase != "" {
			out.Runtime = &st
		}
		if logs, err := gw.runner.Logs(ctx, name, 0); err == nil && len(logs.Lines) > 0 {
			snap := connector.StderrSnapshot{
				Lines:     make([]connector.StderrLine, len(logs.Lines)),
				Dropped:   logs.Dropped,
				Truncated: logs.Truncated,
			}
			for j, l := range logs.Lines {
				snap.Lines[j] = connector.StderrLine{
					Seq:  l.Seq,
					Time: l.Time,
					//nolint:contextcheck // Runner log lines are scrubbed locally.
					Line: gw.scrubLine(l.Line),
				}
			}
			out.Stderr = &snap
		}
	} else {
		if st := source.RuntimeState(); st.Phase != "" {
			out.Runtime = &st
		}
	}
}

func sanitizeStatusError(err error) string {
	return sanitizeStatusMessage(err.Error())
}

func sanitizeStatusMessage(raw string) string {
	s := strings.ToValidUTF8(strings.Join(strings.Fields(raw), " "), "�")
	if len(s) > 512 {
		end := 512
		for !utf8.RuneStart(s[end]) {
			end--
		}
		return s[:end] + "…"
	}
	return s
}

func runtimeStatusDetail(st controlplane.UpstreamRuntimeState) string {
	if msg := strings.TrimSpace(st.LastError); msg != "" {
		return msg
	}
	if st.LastExitCode != nil {
		return fmt.Sprintf("container exited with code %d", *st.LastExitCode)
	}
	if st.Phase == "pulling" && st.PullProgress > 0 {
		return fmt.Sprintf("pulling image (%d%%)", st.PullProgress)
	}
	return "container " + st.Phase
}

func upstreamFingerprint(pins map[string]string) string {
	if len(pins) == 0 {
		return ""
	}
	h := sha256.New()
	for _, name := range slices.Sorted(maps.Keys(pins)) {
		fmt.Fprintf(h, "%s=%s\n", name, pins[name])
	}
	return hex.EncodeToString(h.Sum(nil))
}
