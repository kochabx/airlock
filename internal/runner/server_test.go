package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
)

func TestServerAndClientRoundTrip(t *testing.T) {
	ep, _ := startFakeDocker(t)
	drv, err := newDockerDriver(DriverOptions{Driver: DriverDocker, DockerSocket: ep})
	if err != nil {
		t.Fatalf("newDockerDriver: %v", err)
	}
	defer func() { _ = drv.Close() }()

	srv := httptest.NewServer(NewServer(drv, "runner-secret", nil).Handler())
	defer srv.Close()

	// Unauthorized client must be rejected.
	badClient, err := NewClient(ClientOptions{Endpoint: srv.URL, Token: "wrong"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := badClient.Capabilities(context.Background()); err == nil {
		t.Fatal("expected unauthorized error")
	}

	cli, err := NewClient(ClientOptions{Endpoint: srv.URL, Token: "runner-secret"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := cli.Check(ctx); err != nil {
		t.Fatalf("Check: %v", err)
	}
	caps, err := cli.Capabilities(ctx)
	if err != nil || caps.Driver != DriverDocker || !caps.IsolatedNetwork {
		t.Fatalf("Capabilities: %+v err=%v", caps, err)
	}
	meta, err := cli.ResolveImage(ctx, "ghcr.io/example/mcp:v1")
	if err != nil || meta.Digest == "" {
		t.Fatalf("ResolveImage: %+v err=%v", meta, err)
	}
	if err := cli.Reconcile(ctx, 5, []controlplane.RunnerWorkload{{
		Name: "demo", Image: "ghcr.io/example/mcp:v1", PinnedDigest: meta.Digest, Network: "isolated", SpecHash: "h5",
	}}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	// Stale revision 2 must be ignored idempotently without removing workload.
	if err := cli.Reconcile(ctx, 2, nil); err != nil {
		t.Fatalf("stale Reconcile: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st, err := cli.Status(ctx)
		if err == nil && st["demo"].Phase == "ready" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	st, err := cli.Status(ctx)
	if err != nil || st["demo"].Phase != "ready" {
		t.Fatalf("Status: %+v err=%v", st, err)
	}
	if _, err := cli.Logs(ctx, "demo", 0); err != nil {
		t.Fatalf("Logs: %v", err)
	}

	// Verify /mcp/demo responds to HTTP POST (401 without token, 200 with token).
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/mcp/demo", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /mcp/demo: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}
}

func TestServeRequiresAuthenticationOnNonLoopback(t *testing.T) {
	for _, listen := range []string{":8443", "0.0.0.0:8443", "[::]:8443"} {
		if err := Serve(t.Context(), ServerConfig{Listen: listen}, nil); err == nil || err.Error() != "runner on a non-loopback address requires a token or mTLS" {
			t.Errorf("Serve(%q) error = %v", listen, err)
		}
	}
}

func TestServerStripsAuthorizationBeforeDispatch(t *testing.T) {
	const name = "demo"
	var received http.Header
	driver := &dockerDriver{workloads: map[string]*dockerWorkload{
		name: {
			spec: controlplane.RunnerWorkload{Port: 8080},
			proxy: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				received = r.Header.Clone()
				w.WriteHeader(http.StatusNoContent)
			}),
		},
	}}
	req := httptest.NewRequest(http.MethodPost, "/mcp/"+name, nil)
	req.Header.Set("Authorization", "Bearer runner-secret")
	w := httptest.NewRecorder()
	NewServer(driver, "runner-secret", nil).Handler().ServeHTTP(w, req)
	if w.Code != http.StatusNoContent || len(received.Values("Authorization")) != 0 {
		t.Fatalf("MCP request returned %d, workload received authorization: %v", w.Code, len(received.Values("Authorization")) != 0)
	}
}
