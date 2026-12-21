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
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
)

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

func (d *dockerDriver) ensureImage(ctx context.Context, image string, onProgress func(int)) (controlplane.RunnerImageMeta, error) {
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
			return controlplane.RunnerImageMeta{}, err
		}
		meta, ok, err := d.inspectImage(pctx, image)
		if err != nil {
			return controlplane.RunnerImageMeta{}, err
		}
		if !ok {
			return controlplane.RunnerImageMeta{}, fmt.Errorf("image %q not found after pull", image)
		}
		if onProgress != nil {
			onProgress(100)
		}
		return meta, nil
	})
	if err != nil {
		return controlplane.RunnerImageMeta{}, err
	}
	return v.(controlplane.RunnerImageMeta), nil
}

func (d *dockerDriver) inspectImage(ctx context.Context, ref string) (controlplane.RunnerImageMeta, bool, error) {
	u := d.endpoint + "/images/" + url.PathEscape(ref) + "/json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return controlplane.RunnerImageMeta{}, false, err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return controlplane.RunnerImageMeta{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return controlplane.RunnerImageMeta{}, false, nil
	}
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return controlplane.RunnerImageMeta{}, false, fmt.Errorf("inspect image %q: HTTP %d: %s", ref,
			resp.StatusCode, strings.TrimSpace(string(body)))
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
		return controlplane.RunnerImageMeta{}, false, err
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
	return controlplane.RunnerImageMeta{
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
	//nolint:gosec // Reads Docker credentials from the operator-configured directory.
	raw, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return ""
	}
	registry, _, _ := parseImageRef(image)
	user, pass, found := parseDockerConfigJSON(raw).credentialsFor(registry)
	if !found || user == "" && pass == "" {
		return ""
	}
	host := registry
	if registry == "registry-1.docker.io" {
		host = "https://index.docker.io/v1/"
	}

	payload, _ := json.Marshal(map[string]string{
		"username":      user,
		"password":      pass,
		"serveraddress": host,
	})
	return base64.URLEncoding.EncodeToString(payload)
}

func (d *dockerDriver) ensureIsolatedNetwork(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.endpoint+"/networks/"+dockerIsolatedNet, nil)
	if err != nil {
		return err
	}
	exists, err := d.inspectIsolatedNetwork(ctx, req)
	if err != nil || exists {
		return err
	}
	body, _ := json.Marshal(map[string]any{
		"Internal":       true,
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
	if cresp.StatusCode == http.StatusConflict {
		_ = cresp.Body.Close()
		exists, err := d.inspectIsolatedNetwork(ctx, req)
		if err != nil {
			return err
		}
		if !exists {
			return errors.New("isolated network could not be verified after create conflict")
		}
		return nil
	}
	if cresp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(cresp.Body, 2048))
		return fmt.Errorf("create isolated network: HTTP %d: %s", cresp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (d *dockerDriver) inspectIsolatedNetwork(ctx context.Context, req *http.Request) (bool, error) {
	resp, err := d.client.Do(req.Clone(ctx))
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound:
		return false, nil
	case http.StatusOK:
		var network struct{ Internal bool }
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&network); err != nil {
			return false, fmt.Errorf("inspect isolated network: %w", err)
		}
		if !network.Internal {
			return false, fmt.Errorf("network %s is not internal; remove it before starting isolated workloads", dockerIsolatedNet)
		}
		return true, nil
	default:
		return false, fmt.Errorf("inspect isolated network: HTTP %d", resp.StatusCode)
	}
}

func (d *dockerDriver) createContainer(ctx context.Context, imageRef, imageUser string, spec controlplane.RunnerWorkload) (string, error) {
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
	var netMode string
	switch spec.Network {
	case "", "none":
		netMode = "none"
	case "isolated":
		netMode = dockerIsolatedNet
	case "host":
		netMode = "host"
	default:
		return "", fmt.Errorf("unsupported network mode %q", spec.Network)
	}

	envMap := normalizeWorkloadEnv(spec.Env)
	envSlice := make([]string, 0, len(envMap))
	for k, v := range envMap {
		envSlice = append(envSlice, k+"="+v)
	}

	user, _, _ := strings.Cut(strings.TrimSpace(imageUser), ":")
	uid, uidErr := strconv.ParseUint(user, 10, 32)
	if user == "" || user == "root" || (uidErr == nil && uid == 0) {
		imageUser = "65532:65532"
	}
	payload := map[string]any{
		"Image":        imageRef,
		"User":         imageUser,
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

func (d *dockerDriver) attachContainer(ctx context.Context, cid string, stdio bool) (net.Conn, error) {
	conn, err := d.dialRaw(ctx)
	if err != nil {
		return nil, err
	}
	streams := "stream=1&stderr=1"
	if stdio {
		streams += "&stdin=1&stdout=1"
	}
	reqStr := fmt.Sprintf("POST /containers/%s/attach?%s HTTP/1.1\r\nHost: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n", url.PathEscape(cid), streams)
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
			case 1:
				if _, err := io.CopyN(pw, src, int64(size)); err != nil {
					return
				}
			case 2:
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
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("inspect container network: HTTP %d", resp.StatusCode)
	}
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
	if resp.StatusCode != http.StatusOK {
		return -1, fmt.Errorf("wait for container: HTTP %d", resp.StatusCode)
	}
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
			_ = resp.Body.Close()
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
	_ = resp.Body.Close()
	return nil
}

func (d *dockerDriver) cleanupOrphans(ctx context.Context, desired map[string]controlplane.RunnerWorkload) error {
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
