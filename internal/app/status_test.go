package app

import (
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/admin"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
)

// TestStatusReportsCircuitAndDrift: status shows each downstream's health,
// an open circuit and a drift pause as they are.
func TestStatusReportsCircuitAndDrift(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	gw, _, _ := start(t, path)
	status := gw.Status(t.Context())
	if len(status.Upstreams) != 1 || status.PolicyVersion == "" || status.ConfigVersion == "" {
		t.Fatalf("status %+v", status)
	}
	ops := status.Upstreams[0]
	if ops.Name != "ops" || ops.Transport != "stdio" || !ops.Healthy || ops.Circuit != "closed" || ops.DriftPaused {
		t.Fatalf("healthy server reported as %+v", ops)
	}
	source := gw.rt().downstreams["ops"]
	for range 10 {
		if ticket, err := source.Breaker().Allow(); err == nil {
			source.Breaker().Done(ticket, broker.CallFailed)
		}
	}
	source.PauseUpstream()
	ops = gw.Status(t.Context()).Upstreams[0]
	if ops.Circuit != "open" || !ops.DriftPaused {
		t.Fatalf("open circuit and drift pause not reported: %+v", ops)
	}

	// The admin route serves the same document.
	server := httptest.NewServer(httpserver.Server{
		Data: httpserver.DataPlaneConfig{Server: gw.Server(nil).MCP},
		Admin: httpserver.AdminPlaneConfig{Mount: func(e *gin.Engine, rt *httpserver.Runtime) {
			admin.Mount(e, rt, admin.Config{
				AdminAuth: httpserver.Tokens{"admin": {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}},
				Admin:     adminAPI{gw},
			})
		}},
	}.Handler())
	defer server.Close()
	req := httptest.NewRequest("GET", server.URL+"/admin/status", nil)
	req.RequestURI = ""
	req.Header.Set("Authorization", "Bearer admin")
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if body := string(raw); resp.StatusCode != 200 || !strings.Contains(body, `"driftPaused":true`) || !strings.Contains(body, `"circuit":"open"`) {
		t.Fatalf("admin status %d: %s", resp.StatusCode, body)
	}
}

type stubStatusRunner struct {
	controlplane.RunnerClient
	states map[string]controlplane.UpstreamRuntimeState
}

func (s stubStatusRunner) Status(context.Context) (map[string]controlplane.UpstreamRuntimeState, error) {
	return s.states, nil
}

func (s stubStatusRunner) Logs(context.Context, string, uint64) (controlplane.RunnerLogs, error) {
	return controlplane.RunnerLogs{}, nil
}

func TestStatusReportsRunnerBackoffDetail(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	gw, _, _ := start(t, path)
	gw.bgMu.Lock()
	gw.cancel()
	gw.bgMu.Unlock()
	gw.background.Wait()
	exitCode := 1
	gw.runner = stubStatusRunner{
		RunnerClient: gw.runner,
		states: map[string]controlplane.UpstreamRuntimeState{
			"ops": {
				Phase:               "backoff",
				ConsecutiveFailures: 3,
				LastExitCode:        &exitCode,
				LastError:           "container exited with code 1",
			},
		},
	}

	started := time.Now()
	st := gw.Status(t.Context())
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("Status took %v while runner is in backoff, want immediate return", elapsed)
	}
	ops := st.Upstreams[0]
	if ops.Healthy {
		t.Fatalf("expected unhealthy upstream while in backoff: %+v", ops)
	}
	if ops.Error != "backoff" {
		t.Fatalf("Error = %q, want backoff", ops.Error)
	}
	if !strings.Contains(ops.Detail, "container exited with code 1") {
		t.Fatalf("Detail = %q, want container exit message", ops.Detail)
	}
}

type parallelLogsRunner struct {
	controlplane.RunnerClient
	statusDeadlineOK atomic.Bool
	logsDeadlineOK   atomic.Bool
	arrived          atomic.Int32
	bothEntered      chan struct{}
}

func (r *parallelLogsRunner) Status(ctx context.Context) (map[string]controlplane.UpstreamRuntimeState, error) {
	if d, ok := ctx.Deadline(); ok && time.Until(d) <= statusRunnerTimeout+100*time.Millisecond {
		r.statusDeadlineOK.Store(true)
	}
	return map[string]controlplane.UpstreamRuntimeState{
		"ops":  {Phase: "ready"},
		"ops2": {Phase: "ready"},
	}, nil
}

func (r *parallelLogsRunner) Logs(ctx context.Context, name string, _ uint64) (controlplane.RunnerLogs, error) {
	if d, ok := ctx.Deadline(); ok && time.Until(d) <= statusRunnerTimeout+100*time.Millisecond {
		r.logsDeadlineOK.Store(true)
	}
	if r.arrived.Add(1) == 2 {
		close(r.bothEntered)
	}
	select {
	case <-r.bothEntered:
	case <-ctx.Done():
		return controlplane.RunnerLogs{}, ctx.Err()
	}
	return controlplane.RunnerLogs{
		Lines: []controlplane.RunnerLogLine{{Seq: 1, Time: time.Now(), Line: "log-" + name}},
	}, nil
}

func TestStatusParallelRunnerLogsAndBoundedTimeouts(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	gw, _, _ := start(t, path)

	// Stop background workers before swapping test stubs on gw.
	gw.bgMu.Lock()
	gw.cancel()
	gw.bgMu.Unlock()
	gw.background.Wait()

	rt := gw.rt()
	rt.downstreams["ops2"] = rt.downstreams["ops"]

	runner := &parallelLogsRunner{
		RunnerClient: gw.runner,
		bothEntered:  make(chan struct{}),
	}
	gw.runner = runner

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	st := gw.Status(ctx)
	if len(st.Upstreams) != 2 {
		t.Fatalf("got %d upstreams, want 2", len(st.Upstreams))
	}
	if !runner.statusDeadlineOK.Load() || !runner.logsDeadlineOK.Load() {
		t.Fatalf("expected runner Status and Logs to have <= %v deadline", statusRunnerTimeout)
	}
	for _, u := range st.Upstreams {
		if u.Stderr == nil || len(u.Stderr.Lines) != 1 || u.Stderr.Lines[0].Line != "log-"+u.Name {
			t.Fatalf("unexpected stderr for %s: %+v", u.Name, u.Stderr)
		}
	}
}

func TestAdminStatusCacheAndRefresh(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	gw, _, _ := start(t, path)

	server := httptest.NewServer(httpserver.Server{
		Data: httpserver.DataPlaneConfig{Server: gw.Server(nil).MCP},
		Admin: httpserver.AdminPlaneConfig{Mount: func(e *gin.Engine, rt *httpserver.Runtime) {
			admin.Mount(e, rt, admin.Config{
				AdminAuth: httpserver.Tokens{"admin": {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}},
				Admin:     adminAPI{gw},
			})
		}},
	}.Handler())
	defer server.Close()

	doGet := func(target string) {
		t.Helper()
		req := httptest.NewRequest("GET", server.URL+target, nil)
		req.RequestURI = ""
		req.Header.Set("Authorization", "Bearer admin")
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("GET %s: status %d", target, resp.StatusCode)
		}
	}

	// Concurrent cold-cache CachedStatus calls should all succeed cleanly under -race.
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			st := gw.CachedStatus(t.Context(), 15*time.Second)
			if len(st.Upstreams) != 1 || !st.Upstreams[0].Healthy {
				t.Errorf("unexpected cached status: %+v", st.Upstreams)
			}
		})
	}
	wg.Wait()

	gw.statusCache.mu.Lock()
	firstAt := gw.statusCache.at
	gw.statusCache.mu.Unlock()
	if firstAt.IsZero() {
		t.Fatal("expected statusCache.at to be populated")
	}

	// Default GET /admin/status reuses the health probe cache.
	doGet("/admin/status")
	gw.statusCache.mu.Lock()
	afterCachedAt := gw.statusCache.at
	gw.statusCache.mu.Unlock()
	if !afterCachedAt.Equal(firstAt) {
		t.Fatalf("GET /admin/status bypassed cache: first=%v after=%v", firstAt, afterCachedAt)
	}

	// GET /admin/status?refresh=true forces a fresh probe.
	time.Sleep(5 * time.Millisecond)
	doGet("/admin/status?refresh=true")
	gw.statusCache.mu.Lock()
	afterRefreshAt := gw.statusCache.at
	gw.statusCache.mu.Unlock()
	if !afterRefreshAt.After(firstAt) {
		t.Fatalf("GET /admin/status?refresh=true did not refresh cache: first=%v after=%v", firstAt, afterRefreshAt)
	}
}

func TestStatusSnapshotImmediateAndBroadcast(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	gw, _, _ := start(t, path)

	ch, unsubscribe := gw.SubscribeStatus()
	defer unsubscribe()

	// Seed snapshot via Status(), which also broadcasts to subscribers.
	gw.Status(t.Context())
	select {
	case payload := <-ch:
		if !strings.Contains(string(payload), `"ops"`) {
			t.Fatalf("unexpected broadcast payload: %s", payload)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial status broadcast")
	}

	// StatusSnapshot returns immediately (< 50ms) and overlays live circuit/drift state.
	source := gw.rt().downstreams["ops"]
	source.PauseUpstream()
	started := time.Now()
	st, payload := gw.StatusSnapshot()
	if elapsed := time.Since(started); elapsed > 50*time.Millisecond {
		t.Fatalf("StatusSnapshot took %v, want < 50ms", elapsed)
	}
	if len(st.Upstreams) != 1 || !st.Upstreams[0].DriftPaused || !st.Upstreams[0].Healthy {
		t.Fatalf("unexpected snapshot upstream: %+v", st.Upstreams)
	}
	if !strings.Contains(string(payload), `"driftPaused":true`) {
		t.Fatalf("expected driftPaused in snapshot payload: %s", payload)
	}

	// Subsequent Status() change broadcasts the updated payload.
	gw.Status(t.Context())
	select {
	case next := <-ch:
		if !strings.Contains(string(next), `"driftPaused":true`) {
			t.Fatalf("expected driftPaused in broadcast: %s", next)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for updated status broadcast")
	}
}
