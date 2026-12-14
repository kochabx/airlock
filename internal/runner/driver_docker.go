package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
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
	spec        broker.RunnerWorkload
	cancel      context.CancelFunc
	done        chan struct{}
	mu          sync.RWMutex
	containerID string
	state       broker.UpstreamRuntimeState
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
	d := &dockerDriver{
		endpoint:         baseURL,
		allowHostNetwork: opts.AllowHostNetwork,
		client:           &http.Client{Transport: tr},
		dialRaw:          dialFn,
		workloads:        make(map[string]*dockerWorkload),
	}
	return d, nil
}

func makeDockerDialer(ep string) (func(context.Context) (net.Conn, error), string, error) {
	if strings.HasPrefix(ep, "/") {
		ep = "unix://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil {
		return nil, "", fmt.Errorf("invalid docker endpoint %q: %w", ep, err)
	}
	switch u.Scheme {
	case "unix":
		sockPath := u.Path
		return func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "unix", sockPath)
		}, "http://docker", nil
	case "tcp", "http":
		host := u.Host
		return func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", host)
		}, "http://" + host, nil
	default:
		return nil, "", fmt.Errorf("unsupported docker endpoint scheme %q", u.Scheme)
	}
}

func (d *dockerDriver) Name() string { return DriverDocker }

func (d *dockerDriver) Capabilities(_ context.Context) broker.RunnerCapabilities {
	return broker.RunnerCapabilities{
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

func (d *dockerDriver) ResolveImage(ctx context.Context, image string) (broker.RunnerImageMeta, error) {
	return d.ensureImage(ctx, image, nil)
}

func (d *dockerDriver) ensureImage(ctx context.Context, image string, onProgress func(int)) (broker.RunnerImageMeta, error) {
	if meta, ok, err := d.inspectImage(ctx, image); err == nil && ok {
		return meta, nil
	}
	v, err, _ := d.pulls.Do(image, func() (any, error) {
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dockerPullTimeout)
		defer cancel()
		if onProgress != nil {
			onProgress(5)
		}
		if err := d.pullImage(pctx, image, onProgress); err != nil {
			return broker.RunnerImageMeta{}, err
		}
		meta, ok, err := d.inspectImage(pctx, image)
		if err != nil {
			return broker.RunnerImageMeta{}, err
		}
		if !ok {
			return broker.RunnerImageMeta{}, fmt.Errorf("image %q not found after pull", image)
		}
		if onProgress != nil {
			onProgress(100)
		}
		return meta, nil
	})
	if err != nil {
		return broker.RunnerImageMeta{}, err
	}
	return v.(broker.RunnerImageMeta), nil
}

func (d *dockerDriver) inspectImage(ctx context.Context, ref string) (broker.RunnerImageMeta, bool, error) {
	u := d.endpoint + "/images/" + url.PathEscape(ref) + "/json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return broker.RunnerImageMeta{}, false, err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return broker.RunnerImageMeta{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return broker.RunnerImageMeta{}, false, nil
	}
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return broker.RunnerImageMeta{}, false, fmt.Errorf("inspect image %q: HTTP %d: %s", ref, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload struct {
		ID          string   `json:"Id"`
		RepoDigests []string `json:"RepoDigests"`
		Config      struct {
			Entrypoint []string `json:"Entrypoint"`
			Cmd        []string `json:"Cmd"`
			User       string   `json:"User"`
		} `json:"Config"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return broker.RunnerImageMeta{}, false, err
	}
	digest := ""
	for _, rd := range payload.RepoDigests {
		if _, dPart, ok := strings.Cut(rd, "@"); ok && strings.HasPrefix(dPart, "sha256:") {
			digest = dPart
			break
		}
	}
	if digest == "" && strings.HasPrefix(payload.ID, "sha256:") {
		digest = payload.ID
	}
	return broker.RunnerImageMeta{
		Digest:     digest,
		Entrypoint: payload.Config.Entrypoint,
		Cmd:        payload.Config.Cmd,
		User:       payload.Config.User,
	}, true, nil
}

func (d *dockerDriver) pullImage(ctx context.Context, ref string, onProgress func(int)) error {
	u := d.endpoint + "/images/create?fromImage=" + url.QueryEscape(ref)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return err
	}
	if auth := dockerRegistryAuth(ref); auth != "" {
		req.Header.Set("X-Registry-Auth", auth)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("pull %q: %w", ref, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("pull %q: HTTP %d: %s", ref, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 32*1024), 1<<20)
	for sc.Scan() {
		var evt struct {
			Error          string `json:"error"`
			ProgressDetail struct {
				Current int64 `json:"current"`
				Total   int64 `json:"total"`
			} `json:"progressDetail"`
		}
		if json.Unmarshal(sc.Bytes(), &evt) != nil {
			continue
		}
		if evt.Error != "" {
			return fmt.Errorf("pull %q: %s", ref, evt.Error)
		}
		if onProgress != nil && evt.ProgressDetail.Total > 0 {
			pct := int(10 + (85 * evt.ProgressDetail.Current / evt.ProgressDetail.Total))
			pct = min(max(pct, 10), 95)
			onProgress(pct)
		}
	}
	return sc.Err()
}

func dockerRegistryAuth(image string) string {
	dir := os.Getenv("DOCKER_CONFIG")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return ""
		}
		dir = filepath.Join(home, ".docker")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return ""
	}
	var cfg struct {
		Auths map[string]struct {
			Auth     string `json:"auth"`
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"auths"`
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return ""
	}
	host := "https://index.docker.io/v1/"
	if first, _, ok := strings.Cut(image, "/"); ok && (strings.Contains(first, ".") || strings.Contains(first, ":")) {
		host = first
	}
	entry, ok := cfg.Auths[host]
	if !ok {
		entry, ok = cfg.Auths["https://"+host]
	}
	if !ok {
		return ""
	}
	user, pass := entry.Username, entry.Password
	if user == "" && entry.Auth != "" {
		if dec, err := base64.StdEncoding.DecodeString(entry.Auth); err == nil {
			user, pass, _ = strings.Cut(string(dec), ":")
		}
	}
	if user == "" && pass == "" {
		return ""
	}
	payload, _ := json.Marshal(map[string]string{
		"username":      user,
		"password":      pass,
		"serveraddress": host,
	})
	return base64.URLEncoding.EncodeToString(payload)
}

func (d *dockerDriver) Reconcile(ctx context.Context, workloads []broker.RunnerWorkload) error {
	if len(workloads) > defaultMaxWorkloads {
		return fmt.Errorf("too many workloads (%d > %d)", len(workloads), defaultMaxWorkloads)
	}
	for _, w := range workloads {
		if w.Network == "host" && !d.allowHostNetwork {
			return fmt.Errorf("workload %q: network=host is disabled by runner policy", w.Name)
		}
	}

	desiredMap := make(map[string]broker.RunnerWorkload, len(workloads))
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
			state:  broker.UpstreamRuntimeState{Phase: "pulling"},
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

	cid, err := d.createContainer(ctx, ref, spec)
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
		path := spec.Path
		if path == "" {
			path = "/mcp"
		}
		target, _ := url.Parse(fmt.Sprintf("http://%s:%d", ip, spec.Port))
		proxy := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(target)
				pr.Out.URL.Path = path
			},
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

func pinnedImageRef(image, digest string) string {
	if digest == "" || strings.Contains(image, "@sha256:") {
		return image
	}
	base := image
	if idx := strings.LastIndex(image, "/"); idx >= 0 {
		if colon := strings.Index(image[idx:], ":"); colon >= 0 {
			base = image[:idx+colon]
		}
	} else if before, _, ok := strings.Cut(image, ":"); ok {
		base = before
	}
	return base + "@" + digest
}

func (d *dockerDriver) ensureIsolatedNetwork(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.endpoint+"/networks/"+dockerIsolatedNet, nil)
	if err != nil {
		return err
	}
	resp, err := d.client.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return nil
		}
	}
	body, _ := json.Marshal(map[string]any{
		"Name":           dockerIsolatedNet,
		"Driver":         "bridge",
		"CheckDuplicate": true,
		"Options": map[string]string{
			"com.docker.network.bridge.enable_icc": "false",
		},
	})
	creq, err := http.NewRequestWithContext(ctx, http.MethodPost, d.endpoint+"/networks/create", bytes.NewReader(body))
	if err != nil {
		return err
	}
	creq.Header.Set("Content-Type", "application/json")
	cresp, err := d.client.Do(creq)
	if err != nil {
		return err
	}
	defer cresp.Body.Close()
	if cresp.StatusCode >= 300 && cresp.StatusCode != http.StatusConflict {
		msg, _ := io.ReadAll(io.LimitReader(cresp.Body, 2048))
		return fmt.Errorf("create isolated network: HTTP %d: %s", cresp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (d *dockerDriver) createContainer(ctx context.Context, imageRef string, spec broker.RunnerWorkload) (string, error) {
	memMB := spec.MemoryMB
	if memMB <= 0 {
		memMB = defaultContainerMemMB
	}
	cpus := spec.CPUs
	if cpus <= 0 {
		cpus = defaultContainerCPUs
	}
	pids := int64(spec.PidsLimit)
	if pids <= 0 {
		pids = defaultContainerPids
	}
	netMode := "none"
	switch spec.Network {
	case "", "none":
		netMode = "none"
	case "isolated":
		netMode = dockerIsolatedNet
	case "host":
		if !d.allowHostNetwork {
			return "", errors.New("network: host is disabled")
		}
		netMode = "host"
	default:
		return "", fmt.Errorf("unsupported network mode %q", spec.Network)
	}

	envMap := map[string]string{
		"HOME":             "/tmp",
		"XDG_CACHE_HOME":   "/tmp/.cache",
		"UV_CACHE_DIR":     "/tmp/.uv",
		"NPM_CONFIG_CACHE": "/tmp/.npm",
	}
	maps.Copy(envMap, spec.Env)
	envSlice := make([]string, 0, len(envMap))
	for k, v := range envMap {
		envSlice = append(envSlice, k+"="+v)
	}

	payload := map[string]any{
		"Image":        imageRef,
		"Env":          envSlice,
		"AttachStdin":  spec.Port == 0,
		"AttachStdout": spec.Port == 0,
		"AttachStderr": true,
		"OpenStdin":    spec.Port == 0,
		"Tty":          false,
		"Labels": map[string]string{
			dockerLabelMgmt: "true",
			dockerLabelName: spec.Name,
			dockerLabelHash: spec.SpecHash,
		},
		"HostConfig": map[string]any{
			"NetworkMode":    netMode,
			"ReadonlyRootfs": true,
			"Tmpfs": map[string]string{
				"/tmp": "rw,noexec,nosuid,nodev,size=64m,mode=1777",
			},
			"CapDrop":     []string{"ALL"},
			"SecurityOpt": []string{"no-new-privileges:true"},
			"Memory":      int64(memMB) << 20,
			"NanoCpus":    int64(cpus * 1e9),
			"PidsLimit":   pids,
		},
	}
	if len(spec.Args) > 0 {
		payload["Cmd"] = spec.Args
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.endpoint+"/containers/create", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("create container: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var out struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return "", err
	}
	return out.ID, nil
}

func (d *dockerDriver) attachContainer(ctx context.Context, cid string) (net.Conn, error) {
	conn, err := d.dialRaw(ctx)
	if err != nil {
		return nil, err
	}
	reqStr := fmt.Sprintf("POST /containers/%s/attach?stream=1&stdin=1&stdout=1&stderr=1 HTTP/1.1\r\nHost: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n", url.PathEscape(cid))
	if _, err := io.WriteString(conn, reqStr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols && resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("attach container %s: HTTP %d", cid, resp.StatusCode)
	}
	return &bufferedConn{Conn: conn, r: br}, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// newDockerDemuxStream strips Docker's 8-byte multiplexed stream header
// (stdout -> returned ReadCloser; stderr -> stderr Ring).
func newDockerDemuxStream(src io.Reader, stderr io.Writer) io.ReadCloser {
	pr, pw := io.Pipe()
	go func() {
		defer func() { _ = pw.Close() }()
		hdr := make([]byte, 8)
		for {
			if _, err := io.ReadFull(src, hdr); err != nil {
				return
			}
			streamType := hdr[0]
			size := binary.BigEndian.Uint32(hdr[4:8])
			if size == 0 {
				continue
			}
			switch streamType {
			case 1: // stdout
				if _, err := io.CopyN(pw, src, int64(size)); err != nil {
					return
				}
			case 2: // stderr
				if stderr == nil {
					stderr = io.Discard
				}
				if _, err := io.CopyN(stderr, src, int64(size)); err != nil {
					return
				}
			default:
				if _, err := io.CopyN(io.Discard, src, int64(size)); err != nil {
					return
				}
			}
		}
	}()
	return pr
}

func (d *dockerDriver) startContainer(ctx context.Context, cid string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.endpoint+"/containers/"+url.PathEscape(cid)+"/start", nil)
	if err != nil {
		return err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotModified {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("start container: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (d *dockerDriver) inspectContainerIP(ctx context.Context, cid, network string) (string, error) {
	if network == "host" {
		return "127.0.0.1", nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.endpoint+"/containers/"+url.PathEscape(cid)+"/json", nil)
	if err != nil {
		return "", err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		NetworkSettings struct {
			IPAddress string `json:"IPAddress"`
			Networks  map[string]struct {
				IPAddress string `json:"IPAddress"`
			} `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return "", err
	}
	if n, ok := out.NetworkSettings.Networks[dockerIsolatedNet]; ok && n.IPAddress != "" {
		return n.IPAddress, nil
	}
	if out.NetworkSettings.IPAddress != "" {
		return out.NetworkSettings.IPAddress, nil
	}
	return "", fmt.Errorf("container %s has no IP address", cid)
}

func (d *dockerDriver) waitContainer(ctx context.Context, cid string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.endpoint+"/containers/"+url.PathEscape(cid)+"/wait", nil)
	if err != nil {
		return -1, err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return -1, err
	}
	defer resp.Body.Close()
	var out struct {
		StatusCode int `json:"StatusCode"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return -1, err
	}
	return out.StatusCode, nil
}

func (d *dockerDriver) stopAndRemoveContainer(ctx context.Context, cid string) error {
	stopURL := fmt.Sprintf("%s/containers/%s/stop?t=%d", d.endpoint, url.PathEscape(cid), dockerStopSeconds)
	if req, err := http.NewRequestWithContext(ctx, http.MethodPost, stopURL, nil); err == nil {
		if resp, err := d.client.Do(req); err == nil {
			resp.Body.Close()
		}
	}
	rmURL := fmt.Sprintf("%s/containers/%s?force=true", d.endpoint, url.PathEscape(cid))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, rmURL, nil)
	if err != nil {
		return err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func (d *dockerDriver) cleanupOrphans(ctx context.Context, desired map[string]broker.RunnerWorkload) error {
	filters, _ := json.Marshal(map[string][]string{"label": {dockerLabelMgmt + "=true"}})
	u := d.endpoint + "/containers/json?all=true&filters=" + url.QueryEscape(string(filters))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil
	}
	var list []struct {
		ID     string            `json:"Id"`
		Labels map[string]string `json:"Labels"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&list) != nil {
		return nil
	}
	for _, c := range list {
		name := c.Labels[dockerLabelName]
		hash := c.Labels[dockerLabelHash]
		want, ok := desired[name]
		if !ok || want.SpecHash != hash {
			_ = d.stopAndRemoveContainer(ctx, c.ID)
		}
	}
	return nil
}

func (d *dockerDriver) Status(_ context.Context) map[string]broker.UpstreamRuntimeState {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make(map[string]broker.UpstreamRuntimeState, len(d.workloads))
	for name, dw := range d.workloads {
		dw.mu.RLock()
		out[name] = dw.state
		dw.mu.RUnlock()
	}
	return out
}

func (d *dockerDriver) Logs(_ context.Context, name string, sinceSeq uint64) (broker.RunnerLogs, error) {
	d.mu.RLock()
	dw, ok := d.workloads[name]
	d.mu.RUnlock()
	if !ok {
		return broker.RunnerLogs{}, broker.ErrUpstreamNotFound
	}
	return dw.stderr.Snapshot(sinceSeq), nil
}

func (d *dockerDriver) Handler(name string) (http.Handler, error) {
	d.mu.RLock()
	dw, ok := d.workloads[name]
	d.mu.RUnlock()
	if !ok {
		return nil, broker.ErrUpstreamNotFound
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
