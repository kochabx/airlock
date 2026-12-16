package app

import (
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/gin-gonic/gin"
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
