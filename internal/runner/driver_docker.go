package runner

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"golang.org/x/sync/singleflight"
)

const (
	dockerIsolatedNet = "airlock-mcp-isolated"
	dockerLabelMgmt   = "io.airlock.managed"
	dockerLabelName   = "io.airlock.upstream"
	dockerLabelHash   = "io.airlock.spec-hash"
	dockerPullTimeout = 120 * time.Second
	dockerStopSeconds = 2

	defaultContainerMemMB = 512
	defaultContainerCPUs  = 1.0
	defaultContainerPids  = 128
)

type dockerDriver struct {
	endpoint         string
	allowHostNetwork bool
	client           *http.Client
	dialRaw          func(ctx context.Context) (net.Conn, error)
	pulls            singleflight.Group

	mu        sync.RWMutex
	workloads map[string]*dockerWorkload
	closed    bool
}

type dockerWorkload struct {
	spec        controlplane.RunnerWorkload
	cancel      context.CancelFunc
	done        chan struct{}
	mu          sync.RWMutex
	containerID string
	state       controlplane.UpstreamRuntimeState
	bridge      *StdioBridge
	stderr      *StderrRing
	proxy       http.Handler
}

func newDockerDriver(opts DriverOptions) (*dockerDriver, error) {
	ep := resolveDockerSocket(opts.DockerSocket)
	if ep == "" {
		return nil, errors.New("docker/podman socket not found; set AIRLOCK_DOCKER_SOCKET or DOCKER_HOST")
	}
	dialFn, baseURL, err := makeDockerDialer(ep)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialFn(ctx)
		},
		MaxIdleConns:    16,
		IdleConnTimeout: 30 * time.Second,
	}
	return &dockerDriver{
		endpoint:         baseURL,
		allowHostNetwork: opts.AllowHostNetwork,
		client:           &http.Client{Transport: tr},
		dialRaw:          dialFn,
		workloads:        make(map[string]*dockerWorkload),
	}, nil
}

func (d *dockerDriver) Name() string { return DriverDocker }

func (d *dockerDriver) Capabilities(_ context.Context) controlplane.RunnerCapabilities {
	return controlplane.RunnerCapabilities{
		Driver:           DriverDocker,
		IsolatedNetwork:  true,
		AllowHostNetwork: d.allowHostNetwork,
		MaxWorkloads:     defaultMaxWorkloads,
	}
}

func (d *dockerDriver) Check(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.endpoint+"/_ping", nil)
	if err != nil {
		return err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("docker ping (%s): %w", d.endpoint, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("docker ping returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (d *dockerDriver) ResolveImage(ctx context.Context, image string) (controlplane.RunnerImageMeta, error) {
	return d.ensureImage(ctx, image, nil)
}

func (d *dockerDriver) Reconcile(ctx context.Context, workloads []controlplane.RunnerWorkload) error {
	if err := validateWorkloads(workloads, d.allowHostNetwork, false); err != nil {
		return err
	}

	desiredMap := make(map[string]controlplane.RunnerWorkload, len(workloads))
	for _, w := range workloads {
		desiredMap[w.Name] = w
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return errors.New("runner driver closed")
	}

	var toStop []*dockerWorkload
	for name, w := range d.workloads {
		want, ok := desiredMap[name]
		if !ok || w.spec.SpecHash != want.SpecHash {
			toStop = append(toStop, w)
			delete(d.workloads, name)
		}
	}
	d.mu.Unlock()

	for _, w := range toStop {
		w.cancel()
		<-w.done
	}
	_ = d.cleanupOrphans(ctx, desiredMap)

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return errors.New("runner driver closed")
	}
	for name, want := range desiredMap {
		if _, exists := d.workloads[name]; exists {
			continue
		}
		wctx, cancel := context.WithCancel(context.Background())
		dw := &dockerWorkload{
			spec:   want,
			cancel: cancel,
			done:   make(chan struct{}),
			stderr: NewStderrRing(),
			state:  controlplane.UpstreamRuntimeState{Phase: "pulling"},
		}
		d.workloads[name] = dw
		go d.runWorkload(wctx, dw)
	}
	d.mu.Unlock()
	return nil
}

func (d *dockerDriver) runWorkload(ctx context.Context, dw *dockerWorkload) {
	defer close(dw.done)
	backoff := time.Second
	failures := 0

	for {
		if ctx.Err() != nil {
			return
		}
		err := d.runOnce(ctx, dw)
		if ctx.Err() != nil {
			return
		}
		failures++
		nextRetry := time.Now().UTC().Add(backoff)
		dw.mu.Lock()
		dw.state.Phase = "backoff"
		dw.state.ConsecutiveFailures = failures
		dw.state.NextRetryAt = nextRetry
		if err != nil {
			dw.state.LastError = err.Error()
		}
		dw.mu.Unlock()

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff = min(backoff*2, 60*time.Second)
	}
}

func (d *dockerDriver) runOnce(ctx context.Context, dw *dockerWorkload) error {
	spec := dw.spec
	dw.setState("pulling", 0, "")

	ref := pinnedImageRef(spec.Image, spec.PinnedDigest)
	if _, err := d.ensureImage(ctx, ref, func(pct int) {
		dw.setState("pulling", pct, "")
	}); err != nil {
		return err
	}

	dw.setState("starting", 100, "")
	if spec.Network == "isolated" {
		if err := d.ensureIsolatedNetwork(ctx); err != nil {
			return err
		}
	}

	var binds []string
	if len(spec.Files) > 0 {
		secretDir, err := os.MkdirTemp("", "airlock-secrets-*")
		if err != nil {
			return fmt.Errorf("create secret temp dir: %w", err)
		}
		defer os.RemoveAll(secretDir)
		for i, p := range slices.Sorted(maps.Keys(spec.Files)) {
			hostFile := filepath.Join(secretDir, fmt.Sprintf("f%d", i))
			if err := os.WriteFile(hostFile, []byte(spec.Files[p]), 0o444); err != nil {
				return fmt.Errorf("write secret file %q: %w", p, err)
			}
			binds = append(binds, hostFile+":"+p+":ro")
		}
	}

	cid, err := d.createContainer(ctx, ref, spec, binds)
	if err != nil {
		return err
	}
	dw.mu.Lock()
	dw.containerID = cid
	dw.mu.Unlock()

	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = d.stopAndRemoveContainer(stopCtx, cid)
		dw.mu.Lock()
		bridge := dw.bridge
		dw.bridge = nil
		dw.proxy = nil
		dw.containerID = ""
		dw.mu.Unlock()
		if bridge != nil {
			_ = bridge.Close()
		}
	}()

	var attachConn net.Conn
	if spec.Port == 0 {
		conn, err := d.attachContainer(ctx, cid)
		if err != nil {
			return err
		}
		attachConn = conn
	}

	if err := d.startContainer(ctx, cid); err != nil {
		if attachConn != nil {
			_ = attachConn.Close()
		}
		return err
	}

	if spec.Port > 0 {
		ip, err := d.inspectContainerIP(ctx, cid, spec.Network)
		if err != nil {
			return err
		}
		proxy, err := newReverseProxy(fmt.Sprintf("http://%s:%d", ip, spec.Port), spec.Path, "")
		if err != nil {
			return err
		}
		dw.mu.Lock()
		dw.proxy = proxy
		dw.mu.Unlock()
	} else {
		demux := newDockerDemuxStream(attachConn, dw.stderr)
		bridge := NewStdioBridge(attachConn, demux, dw.stderr)
		dw.mu.Lock()
		dw.bridge = bridge
		dw.mu.Unlock()
	}

	dw.mu.Lock()
	dw.state.Phase = "ready"
	dw.state.PullProgress = 100
	dw.state.LastError = ""
	dw.state.ConsecutiveFailures = 0
	dw.state.NextRetryAt = time.Time{}
	dw.mu.Unlock()

	exitCode, err := d.waitContainer(ctx, cid)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	dw.mu.Lock()
	dw.state.LastExitCode = &exitCode
	dw.mu.Unlock()
	if err != nil {
		return err
	}
	return fmt.Errorf("container exited with code %d", exitCode)
}

func (dw *dockerWorkload) setState(phase string, progress int, errMsg string) {
	dw.mu.Lock()
	defer dw.mu.Unlock()
	dw.state.Phase = phase
	dw.state.PullProgress = progress
	if errMsg != "" {
		dw.state.LastError = errMsg
	}
}

func (d *dockerDriver) Status(_ context.Context) map[string]controlplane.UpstreamRuntimeState {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make(map[string]controlplane.UpstreamRuntimeState, len(d.workloads))
	for name, dw := range d.workloads {
		dw.mu.RLock()
		out[name] = dw.state
		dw.mu.RUnlock()
	}
	return out
}

func (d *dockerDriver) Logs(_ context.Context, name string, sinceSeq uint64) (controlplane.RunnerLogs, error) {
	d.mu.RLock()
	dw, ok := d.workloads[name]
	d.mu.RUnlock()
	if !ok {
		return controlplane.RunnerLogs{}, controlplane.ErrUpstreamNotFound
	}
	return dw.stderr.Snapshot(sinceSeq), nil
}

func (d *dockerDriver) Handler(_ context.Context, name string) (http.Handler, error) {
	d.mu.RLock()
	dw, ok := d.workloads[name]
	d.mu.RUnlock()
	if !ok {
		return nil, controlplane.ErrUpstreamNotFound
	}
	dw.mu.RLock()
	defer dw.mu.RUnlock()
	if dw.proxy != nil {
		return dw.proxy, nil
	}
	if dw.bridge != nil {
		return dw.bridge, nil
	}
	return nil, errors.New("workload is not ready yet")
}

func (d *dockerDriver) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	wlist := make([]*dockerWorkload, 0, len(d.workloads))
	for _, dw := range d.workloads {
		wlist = append(wlist, dw)
	}
	d.workloads = map[string]*dockerWorkload{}
	d.mu.Unlock()

	for _, dw := range wlist {
		dw.cancel()
		<-dw.done
	}
	return nil
}
