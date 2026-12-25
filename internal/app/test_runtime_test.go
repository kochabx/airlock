package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/runner"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const testRunnerToken = "test-runner-token"

type testRunnerClient struct {
	brokercp.RunnerClient
	srv *httptest.Server
	drv *testSubprocessDriver
}

func (c *testRunnerClient) Close() error {
	err := c.RunnerClient.Close()
	c.srv.Close()
	_ = c.drv.Close()
	return err
}

func init() {
	if os.Getenv("AIRLOCK_TEST_CHILD_MARKER") == "" {
		defaultRunnerClient = func(cfg controlplane.Config) (brokercp.RunnerClient, error) {
			if os.Getenv("AIRLOCK_TEST_NO_RUNNER") == "1" {
				return nil, nil
			}
			if cfg.Runtime != nil && cfg.Runtime.Endpoint != "" {
				var tok string
				if !cfg.Runtime.Token.IsZero() {
					var err error
					tok, err = cfg.Runtime.Token.Reveal()
					if err != nil {
						return nil, err
					}
				}
				return runner.NewClient(runner.ClientOptions{
					Endpoint: cfg.Runtime.Endpoint,
					Token:    tok,
				})
			}
			drv := newTestSubprocessDriver()
			srv := httptest.NewServer(runner.NewServer(drv, testRunnerToken, nil).Handler())
			cli, err := runner.NewClient(runner.ClientOptions{
				Endpoint: srv.URL,
				Token:    testRunnerToken,
			})
			if err != nil {
				srv.Close()
				return nil, err
			}
			return &testRunnerClient{RunnerClient: cli, srv: srv, drv: drv}, nil
		}
	}
}

type testSubprocessWorkload struct {
	spec   brokercp.RunnerWorkload
	cancel context.CancelFunc
	done   chan struct{}

	mu     sync.RWMutex
	cmd    *exec.Cmd
	bridge *runner.StdioBridge
	ring   *runner.StderrRing
	state  brokercp.UpstreamRuntimeState
}

type testSubprocessDriver struct {
	mu        sync.RWMutex
	workloads map[string]*testSubprocessWorkload
	closed    bool
}

func newTestSubprocessDriver() *testSubprocessDriver {
	return &testSubprocessDriver{workloads: make(map[string]*testSubprocessWorkload)}
}

func (d *testSubprocessDriver) Name() string { return runner.DriverDocker }

func (d *testSubprocessDriver) Capabilities(_ context.Context) brokercp.RunnerCapabilities {
	return brokercp.RunnerCapabilities{
		Driver:          runner.DriverDocker,
		IsolatedNetwork: true,
		MaxWorkloads:    64,
	}
}

func (d *testSubprocessDriver) ResolveImage(_ context.Context, image string) (brokercp.RunnerImageMeta, error) {
	sum := sha256.Sum256([]byte(image))
	return brokercp.RunnerImageMeta{Digest: "sha256:" + hex.EncodeToString(sum[:])}, nil
}

func (d *testSubprocessDriver) Reconcile(_ context.Context, workloads []brokercp.RunnerWorkload) error {
	desired := make(map[string]brokercp.RunnerWorkload, len(workloads))
	for _, w := range workloads {
		desired[w.Name] = w
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return errors.New("driver closed")
	}
	var toStop []*testSubprocessWorkload
	for name, cur := range d.workloads {
		want, ok := desired[name]
		if !ok || cur.spec.SpecHash != want.SpecHash {
			toStop = append(toStop, cur)
			delete(d.workloads, name)
		}
	}
	for name, want := range desired {
		if _, exists := d.workloads[name]; exists {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		w := &testSubprocessWorkload{
			spec:   want,
			cancel: cancel,
			done:   make(chan struct{}),
			ring:   runner.NewStderrRing(),
			state:  brokercp.UpstreamRuntimeState{Phase: "starting"},
		}
		d.workloads[name] = w
		// Start first instance synchronously so immediate calls succeed.
		ready := make(chan struct{}, 1)
		go runTestSubprocessLoop(ctx, w, ready)
		<-ready
	}
	d.mu.Unlock()

	for _, cur := range toStop {
		cur.cancel()
		<-cur.done
	}
	return nil
}

func runTestSubprocessLoop(ctx context.Context, w *testSubprocessWorkload, ready chan struct{}) {
	defer close(w.done)
	first := true
	for ctx.Err() == nil {
		cmd, bridge, waitDone, err := spawnTestChild(w.spec, w.ring)
		if err != nil {
			w.mu.Lock()
			w.state = brokercp.UpstreamRuntimeState{Phase: "backoff", LastError: err.Error()}
			w.mu.Unlock()
			if first {
				close(ready)
				first = false
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(20 * time.Millisecond):
				continue
			}
		}

		w.mu.Lock()
		w.cmd = cmd
		w.bridge = bridge
		w.state = brokercp.UpstreamRuntimeState{Phase: "ready", PullProgress: 100}
		w.mu.Unlock()
		if first {
			close(ready)
			first = false
		}

		select {
		case <-ctx.Done():
			// Close bridge/stdin first so TestMCPChild exits cleanly and writes marker.
			_ = bridge.Close()
			select {
			case <-waitDone:
			case <-time.After(2 * time.Second):
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				<-waitDone
			}
			return
		case err := <-waitDone:
			_ = bridge.Close()
			w.mu.Lock()
			w.bridge = nil
			w.cmd = nil
			if err != nil && cmd.ProcessState != nil {
				code := cmd.ProcessState.ExitCode()
				w.state.Phase = "backoff"
				w.state.LastExitCode = &code
				w.state.LastError = fmt.Sprintf("exit %d", code)
			}
			w.mu.Unlock()
			// Quick restart for crash-recovery tests.
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
}

func spawnTestChild(spec brokercp.RunnerWorkload, ring *runner.StderrRing) (*exec.Cmd, *runner.StdioBridge, <-chan error, error) {
	bin := spec.Image
	if !strings.HasPrefix(bin, "/") {
		var err error
		bin, err = os.Executable()
		if err != nil {
			return nil, nil, nil, err
		}
	}
	//nolint:gosec // G204: test-only mock running os.Executable() with TestMCPChild
	cmd := exec.Command(bin, spec.Args...)
	marker := os.Getenv("AIRLOCK_TEST_CHILD_MARKER")
	if marker == "" {
		marker = "1"
	}
	env := []string{"AIRLOCK_TEST_CHILD_MARKER=" + marker}
	for k, v := range spec.Env {
		env = append(env, k+"="+v)
	}
	if race := os.Getenv("GORACE"); race != "" {
		env = append(env, "GORACE="+race)
	}
	for _, k := range []string{"AIRLOCK_TEST_CRASH_MARKER", "AIRLOCK_TEST_DESCRIPTION"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	if spec.Image == "mock/ops:latest" {
		if v := os.Getenv("AIRLOCK_TEST_ID_DEV"); v != "" {
			env = append(env, "AIRLOCK_TEST_ID_DEV="+v)
		}
	}
	if spec.Image == "mock/ops-prod:latest" {
		if v := os.Getenv("AIRLOCK_TEST_ID_PROD"); v != "" {
			env = append(env, "AIRLOCK_TEST_ID_PROD="+v)
		}
	}
	cmd.Env = env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	cmd.Stderr = ring
	if err := cmd.Start(); err != nil {
		return nil, nil, nil, err
	}
	bridge := runner.NewStdioBridge(stdin, stdout, ring)
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()
	return cmd, bridge, waitDone, nil
}

func (d *testSubprocessDriver) Status(_ context.Context) map[string]brokercp.UpstreamRuntimeState {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make(map[string]brokercp.UpstreamRuntimeState, len(d.workloads))
	for name, w := range d.workloads {
		w.mu.RLock()
		out[name] = w.state
		w.mu.RUnlock()
	}
	return out
}

func (d *testSubprocessDriver) Logs(_ context.Context, name string, sinceSeq uint64) (brokercp.RunnerLogs, error) {
	d.mu.RLock()
	w, ok := d.workloads[name]
	d.mu.RUnlock()
	if !ok {
		return brokercp.RunnerLogs{}, brokercp.ErrUpstreamNotFound
	}
	return w.ring.Snapshot(sinceSeq), nil
}

func (d *testSubprocessDriver) Handler(_ context.Context, name string) (http.Handler, error) {
	d.mu.RLock()
	w, ok := d.workloads[name]
	d.mu.RUnlock()
	if !ok {
		return nil, brokercp.ErrUpstreamNotFound
	}
	w.mu.RLock()
	br := w.bridge
	w.mu.RUnlock()
	if br == nil {
		return nil, errors.New("not ready")
	}
	return br, nil
}

func (d *testSubprocessDriver) Check(context.Context) error { return nil }

func (d *testSubprocessDriver) Close() error {
	d.mu.Lock()
	d.closed = true
	list := make([]*testSubprocessWorkload, 0, len(d.workloads))
	for _, w := range d.workloads {
		list = append(list, w)
	}
	d.workloads = map[string]*testSubprocessWorkload{}
	d.mu.Unlock()
	for _, w := range list {
		w.cancel()
		<-w.done
	}
	return nil
}

type testToolSeed struct {
	Upstream    string
	Downstream  string
	Description string
	InputSchema map[string]any
	Spec        brokercp.ToolSpec
}

func seedTestTools(t *testing.T, gw *Gateway, tools ...testToolSeed) {
	t.Helper()
	ctx := t.Context()
	// Probe live downstreams first so we approve their real descriptors when available.
	_, _, _, _ = gw.SyncCapabilities(ctx)
	var missing []testToolSeed
	byUpstream := map[string][]broker.Descriptor{}
	for _, item := range tools {
		if cur, err := gw.Capabilities.GetTool(ctx, item.Upstream, item.Downstream); err == nil && (cur.PendingSHA256 != "" || cur.ApprovedSHA256 != "") {
			continue
		}
		missing = append(missing, item)
		schema := item.InputSchema
		if schema == nil {
			schema = map[string]any{"type": "object"}
		}
		byUpstream[item.Upstream] = append(byUpstream[item.Upstream], broker.Descriptor{
			Name:        item.Downstream,
			Description: item.Description,
			InputSchema: schema,
		})
	}
	for upstream, descs := range byUpstream {
		seq, err := gw.Capabilities.BeginScan(ctx, upstream)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := gw.Capabilities.CommitScan(ctx, upstream, seq, descs, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	_ = missing
	for _, item := range tools {
		spec := item.Spec
		if spec.ExposedName == "" {
			spec.ExposedName = item.Upstream + "." + item.Downstream
		}
		if spec.Access == "" {
			spec.Access = string(broker.AccessRead)
		}
		if _, err := gw.Capabilities.ApproveTool(ctx, item.Upstream, item.Downstream, "", &spec, "test", 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := gw.Plane.Sync(ctx); err != nil {
		t.Fatal(err)
	}
}

func toolNames(t *testing.T, session *mcp.ClientSession) []string {
	t.Helper()
	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	return names
}

func seedStdioTools(t *testing.T, gw *Gateway) {
	t.Helper()
	seedTestTools(t, gw,
		testToolSeed{
			Upstream:    "k8s",
			Downstream:  "pods_list_in_namespace",
			Description: "List pods in an authorized namespace.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"namespace": map[string]any{"type": "string", "minLength": 1},
					"limit":     map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
				},
				"required": []string{"namespace"},
			},
			Spec: brokercp.ToolSpec{ExposedName: "k8s.list_pods", Access: "read", Scope: "namespace", ParamLocks: map[string]any{"namespace": "orders"}},
		},
		testToolSeed{
			Upstream:    "k8s",
			Downstream:  "pods_get",
			Description: "Get a named pod in an authorized namespace.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"namespace": map[string]any{"type": "string", "minLength": 1},
					"name":      map[string]any{"type": "string", "minLength": 1},
				},
				"required": []string{"namespace", "name"},
			},
			Spec: brokercp.ToolSpec{ExposedName: "k8s.get_pod", Access: "read", Scope: "namespace", ParamLocks: map[string]any{"namespace": "orders"}},
		},
		testToolSeed{
			Upstream:    "k8s",
			Downstream:  "events_list",
			Description: "List events in an authorized namespace.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"namespace": map[string]any{"type": "string", "minLength": 1},
					"limit":     map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
				},
				"required": []string{"namespace"},
			},
			Spec: brokercp.ToolSpec{ExposedName: "k8s.list_events", Access: "read", Scope: "namespace", ParamLocks: map[string]any{"namespace": "orders"}},
		},
	)
}
