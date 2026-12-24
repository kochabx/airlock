package runner

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
)

type fakeDockerDaemon struct {
	mu          sync.Mutex
	pulled      bool
	created     map[string]any
	started     bool
	stopped     bool
	removed     bool
	netCreated  bool
	netInternal bool
	waitCh      chan struct{}
}

func startFakeDocker(t *testing.T) (string, *fakeDockerDaemon) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	f := &fakeDockerDaemon{waitCh: make(chan struct{})}

	mux := http.NewServeMux()
	mux.HandleFunc("/_ping", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/images/create", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		f.pulled = true
		f.mu.Unlock()
		_, _ = io.WriteString(w, `{"status":"Pulling","progressDetail":{"current":50,"total":100}}`+"\n")
		_, _ = io.WriteString(w, `{"status":"Status: Downloaded newer image"}`+"\n")
	})
	mux.HandleFunc("/images/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		pulled := f.pulled
		f.mu.Unlock()
		if !pulled {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Id":          "sha256:deadbeef",
			"RepoDigests": []string{"ghcr.io/example/mcp@sha256:1111111111111111111111111111111111111111111111111111111111111111"},
			"Config": map[string]any{
				"Entrypoint": []string{"/app/mcp"},
				"Cmd":        []string{"--stdio"},
				"User":       "0:0",
			},
		})
	})
	mux.HandleFunc("/networks/create", func(w http.ResponseWriter, r *http.Request) {
		var network struct{ Internal bool }
		_ = json.NewDecoder(r.Body).Decode(&network)
		f.mu.Lock()
		f.netInternal = network.Internal
		f.netCreated = true
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"Id":"net-1"}`)
	})
	mux.HandleFunc("/networks/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		ok, internal := f.netCreated, f.netInternal
		f.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"Internal": internal})
	})
	mux.HandleFunc("/containers/create", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.created = body
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"Id":"ctr-1"}`)
	})
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `[]`)
	})
	mux.HandleFunc("/containers/ctr-1/attach", func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
		go func() {
			defer conn.Close()
			sc := bufio.NewScanner(brw)
			for sc.Scan() {
				var req struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
				}
				if json.Unmarshal(sc.Bytes(), &req) != nil || len(req.ID) == 0 {
					continue
				}
				resp := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}`+"\n", string(req.ID))
				hdr := make([]byte, 8)
				hdr[0] = 1 // stdout
				binary.BigEndian.PutUint32(hdr[4:8], uint32(len(resp)))
				_, _ = conn.Write(hdr)
				_, _ = io.WriteString(conn, resp)
			}
			_ = sc.Err()
		}()
	})
	mux.HandleFunc("/containers/ctr-1/start", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		f.started = true
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/containers/ctr-1/wait", func(w http.ResponseWriter, _ *http.Request) {
		<-f.waitCh
		_, _ = io.WriteString(w, `{"StatusCode":0}`)
	})
	mux.HandleFunc("/containers/ctr-1/stop", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		f.stopped = true
		f.mu.Unlock()
		select {
		case <-f.waitCh:
		default:
			close(f.waitCh)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/containers/ctr-1", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			f.mu.Lock()
			f.removed = true
			f.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		}
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = os.Remove(sock)
	})
	return "unix://" + sock, f
}

func TestDockerDriverHardeningAndLifecycle(t *testing.T) {
	ep, fake := startFakeDocker(t)
	d, err := newDockerDriver(DriverOptions{
		Driver:       DriverDocker,
		DockerSocket: ep,
	})
	if err != nil {
		t.Fatalf("newDockerDriver: %v", err)
	}
	defer func() { _ = d.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := d.Check(ctx); err != nil {
		t.Fatalf("Check: %v", err)
	}
	meta, err := d.ResolveImage(ctx, "ghcr.io/example/mcp:v1")
	if err != nil {
		t.Fatalf("ResolveImage: %v", err)
	}
	if !strings.HasPrefix(meta.Digest, "sha256:") {
		t.Fatalf("expected sha256 digest, got %q", meta.Digest)
	}

	host := controlplane.RunnerWorkload{Name: "demo", Network: "host"}
	if err := validateWorkloads([]controlplane.RunnerWorkload{host}, false, false); err != nil {
		t.Fatalf("host workload: %v", err)
	}
	if err := d.Reconcile(ctx, []controlplane.RunnerWorkload{{
		Name: "demo", Network: "isolated", EgressAllow: []string{"10.1.2.3"},
	}}); err == nil || !strings.Contains(err.Error(), "Kubernetes") {
		t.Fatalf("Docker accepted unsupported egressAllow: %v", err)
	}
	if err := d.Reconcile(ctx, []controlplane.RunnerWorkload{{
		Name: "demo", Mounts: []controlplane.RunnerMount{{Kind: "secret", Name: "s", MountPath: "/etc/mcp/s"}},
	}}); err == nil || !strings.Contains(err.Error(), "Kubernetes") {
		t.Fatalf("Docker accepted unsupported mounts: %v", err)
	}

	err = d.Reconcile(ctx, []controlplane.RunnerWorkload{{
		Name:         "demo",
		Image:        "ghcr.io/example/mcp:v1",
		PinnedDigest: meta.Digest,
		Network:      "isolated",
		SpecHash:     "h1",
		Env:          map[string]string{"API_KEY": "secret"},
	}})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	// Wait for workload to become ready.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st := d.Status(ctx)["demo"]
		if st.Phase == "ready" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st := d.Status(ctx)["demo"]; st.Phase != "ready" {
		t.Fatalf("expected ready state, got %+v", st)
	}

	// Verify hardening in container create payload.
	fake.mu.Lock()
	hc, _ := fake.created["HostConfig"].(map[string]any)
	user, internal := fake.created["User"], fake.netInternal
	fake.mu.Unlock()
	if user != "65532:65532" || !internal {
		t.Fatalf("container user = %v, network internal = %v", user, internal)
	}
	if hc == nil {
		t.Fatal("missing HostConfig")
	}
	if hc["ReadonlyRootfs"] != true {
		t.Fatalf("expected ReadonlyRootfs=true, got %v", hc["ReadonlyRootfs"])
	}
	if hc["NetworkMode"] != dockerIsolatedNet {
		t.Fatalf("expected NetworkMode=%s, got %v", dockerIsolatedNet, hc["NetworkMode"])
	}

	// Verify handler exists and responds.
	h, err := d.Handler(context.Background(), "demo")
	if err != nil || h == nil {
		t.Fatalf("Handler: %v", err)
	}

	// Remove workload.
	if err := d.Reconcile(ctx, nil); err != nil {
		t.Fatalf("Reconcile empty: %v", err)
	}
	fake.mu.Lock()
	removed := fake.removed
	fake.mu.Unlock()
	if !removed {
		t.Fatal("expected container to be removed")
	}
}
