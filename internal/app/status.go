package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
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
	"golang.org/x/sync/singleflight"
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

const (
	statusProbeTimeout  = 3 * time.Second
	statusRunnerTimeout = 2 * time.Second
)

type cachedUpstreamHealth struct {
	healthy bool
	err     string
	detail  string
}

type statusHealthCache struct {
	mu     sync.Mutex
	at     time.Time
	byName map[string]cachedUpstreamHealth
	flight singleflight.Group
}

// Status probes every upstream in parallel. Probes never change pins, drift
// marks or breaker state beyond what a normal ping does.
func (gw *Gateway) Status(ctx context.Context) Status {
	st := gw.statusWithMaxAge(ctx, 0)
	gw.statusObs.publish(st)
	return st
}

// StatusSnapshot returns the latest status snapshot immediately from memory
// without waiting on network, database, or runner probes, overlaying live
// in-memory config, circuit breaker, and drift-pause state.
func (gw *Gateway) StatusSnapshot() (Status, []byte) {
	snapshot := gw.Plane.Current()
	rt := snapshot.Value
	out := Status{
		ConfigVersion:  snapshot.Version,
		Loaded:         snapshot.Loaded,
		PolicyVersion:  rt.policy.Version(),
		SecurityFields: gw.securityFields(rt),
		Upstreams:      []UpstreamStatus{},
	}
	snap := gw.statusObs.latest.Load()
	var byName map[string]UpstreamStatus
	if snap != nil {
		out.Sync = snap.status.Sync
		out.ToolReviews = snap.status.ToolReviews
		byName = make(map[string]UpstreamStatus, len(snap.status.Upstreams))
		for _, u := range snap.status.Upstreams {
			byName[u.Name] = u
		}
	} else {
		gw.statusObs.requestRefresh()
	}

	names := slices.Sorted(maps.Keys(rt.downstreams))
	out.Upstreams = make([]UpstreamStatus, len(names))
	for i, name := range names {
		source := rt.downstreams[name]
		src := controlplane.SourceYAML
		if u, ok := rt.upstreams[name]; ok && u.Source != "" {
			src = u.Source
		}
		pins := source.Pins()
		u := UpstreamStatus{
			Name:        name,
			Transport:   source.Settings.Transport,
			Source:      src,
			Circuit:     string(source.Breaker().State()),
			DriftPaused: source.Paused(),
			Pins:        len(pins),
			Fingerprint: upstreamFingerprint(pins),
		}
		if prev, ok := byName[name]; ok {
			u.Healthy = prev.Healthy
			u.Error = prev.Error
			u.Detail = prev.Detail
			u.Stderr = prev.Stderr
			if prev.Runtime != nil {
				u.Runtime = prev.Runtime
			} else if st := source.RuntimeState(); st.Phase != "" {
				u.Runtime = &st
			}
		} else if st := source.RuntimeState(); st.Phase != "" {
			u.Runtime = &st
		}
		out.Upstreams[i] = u
	}
	payload, _ := json.Marshal(out)
	return out, payload
}

// SubscribeStatus subscribes to background status snapshot updates.
func (gw *Gateway) SubscribeStatus() (<-chan []byte, func()) {
	return gw.statusObs.subscribe()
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
		Upstreams:      []UpstreamStatus{},
	}
	names := slices.Sorted(maps.Keys(rt.downstreams))
	out.Upstreams = make([]UpstreamStatus, len(names))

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
	wg.Go(func() {
		out.Sync = gw.syncStatus(ctx)
	})
	if gw.ToolReviews != nil {
		wg.Go(func() {
			if reviews, err := gw.ToolReviews.List(ctx, ""); err == nil {
				counts := make(map[string]int)
				for _, r := range reviews {
					counts[string(r.State)]++
				}
				out.ToolReviews = counts
			}
		})
	}

	var runnerStates map[string]controlplane.UpstreamRuntimeState
	runnerReady := make(chan struct{})
	if gw.runner != nil {
		wg.Go(func() {
			defer close(runnerReady)
			rctx, cancel := context.WithTimeout(ctx, statusRunnerTimeout)
			defer cancel()
			runnerStates, _ = gw.runner.Status(rctx)
		})
	} else {
		close(runnerReady)
	}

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
		if source.Settings.Transport == broker.TransportStdio && gw.runner != nil {
			wg.Go(func() {
				<-runnerReady
				gw.upstreamRuntimeStatus(ctx, name, source, runnerStates[name], &out.Upstreams[i])
			})
		} else {
			if st := source.RuntimeState(); st.Phase != "" {
				out.Upstreams[i].Runtime = &st
			}
		}
	}

	healthByName := cached
	if needProbe {
		wg.Go(func() {
			if maxAge > 0 {
				probeCtx := context.WithoutCancel(ctx)
				ch := gw.statusCache.flight.DoChan("probe", func() (any, error) {
					select {
					case <-runnerReady:
					case <-probeCtx.Done():
						return nil, probeCtx.Err()
					}
					return gw.probeAll(probeCtx, names, rt.downstreams, runnerStates), nil
				})
				select {
				case <-ctx.Done():
				case res := <-ch:
					if res.Val != nil {
						healthByName = res.Val.(map[string]cachedUpstreamHealth)
					}
				}
				return
			}
			select {
			case <-runnerReady:
			case <-ctx.Done():
				return
			}
			healthByName = gw.probeAll(ctx, names, rt.downstreams, runnerStates)
		})
	}
	wg.Wait()

	for i, name := range names {
		h := healthByName[name]
		out.Upstreams[i].Healthy = h.healthy
		out.Upstreams[i].Error = h.err
		out.Upstreams[i].Detail = h.detail
	}
	return out
}

func (gw *Gateway) probeAll(
	ctx context.Context,
	names []string,
	downstreams map[string]*connector.MCP,
	runnerStates map[string]controlplane.UpstreamRuntimeState,
) map[string]cachedUpstreamHealth {
	probed := make([]cachedUpstreamHealth, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		source := downstreams[name]
		wg.Go(func() {
			if source.Settings.Transport == broker.TransportStdio && gw.runner != nil {
				if st, ok := runnerStates[name]; ok && st.Phase != "" && st.Phase != "ready" {
					probed[i].err = st.Phase
					//nolint:contextcheck // Runner diagnostics are scrubbed locally.
					probed[i].detail = sanitizeStatusMessage(gw.scrubLine(runtimeStatusDetail(st)))
					return
				}
			}
			probe, cancel := context.WithTimeout(ctx, statusProbeTimeout)
			defer cancel()
			if err := source.Health(probe); err != nil {
				probed[i].err = "unreachable"
				if probe.Err() != nil {
					probed[i].err = "timeout"
				}
				probed[i].detail = sanitizeStatusError(err)
				return
			}
			probed[i].healthy = true
		})
	}
	wg.Wait()

	next := make(map[string]cachedUpstreamHealth, len(names))
	for i, name := range names {
		next[name] = probed[i]
	}
	gw.statusCache.mu.Lock()
	gw.statusCache.byName = next
	gw.statusCache.at = time.Now()
	gw.statusCache.mu.Unlock()
	return next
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
		lctx, cancel := context.WithTimeout(ctx, statusRunnerTimeout)
		defer cancel()
		if logs, err := gw.runner.Logs(lctx, name, 0); err == nil && len(logs.Lines) > 0 {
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
