package runner

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
)

func (k *k8sDriver) loadPullSecretAuths(ctx context.Context) dockerAuthConfig {
	merged := dockerAuthConfig{Auths: map[string]struct {
		Auth     string `json:"auth"`
		Username string `json:"username"`
		Password string `json:"password"`
	}{}}
	path := fmt.Sprintf("/api/v1/namespaces/%s/secrets", url.PathEscape(k.namespace))
	body, status, err := k.k8sDo(ctx, http.MethodGet, path, nil)
	if err != nil || status >= 300 {
		return merged
	}
	var list struct {
		Items []struct {
			Type string            `json:"type"`
			Data map[string]string `json:"data"`
		} `json:"items"`
	}
	if json.Unmarshal(body, &list) != nil {
		return merged
	}
	for _, s := range list.Items {
		if s.Type != "kubernetes.io/dockerconfigjson" {
			continue
		}
		b64 := s.Data[".dockerconfigjson"]
		if b64 == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		parsed := parseDockerConfigJSON(raw)
		maps.Copy(merged.Auths, parsed.Auths)
	}
	return merged
}

func (k *k8sDriver) acquireLease(ctx context.Context) (bool, error) {
	path := fmt.Sprintf("/apis/coordination.k8s.io/v1/namespaces/%s/leases/%s", url.PathEscape(k.namespace), url.PathEscape(k.leaseName))
	now := time.Now().UTC()
	stamp := now.Format("2006-01-02T15:04:05.000000Z07:00")
	body, status, err := k.k8sDo(ctx, http.MethodGet, path, nil)
	if err != nil {
		return false, err
	}
	if status == http.StatusNotFound {
		lease := map[string]any{
			"apiVersion": "coordination.k8s.io/v1",
			"kind":       "Lease",
			"metadata":   map[string]any{"name": k.leaseName, "namespace": k.namespace},
			"spec": map[string]any{
				"holderIdentity":       k.holderID,
				"leaseDurationSeconds": 30,
				"acquireTime":          stamp,
				"renewTime":            stamp,
			},
		}
		createPath := fmt.Sprintf("/apis/coordination.k8s.io/v1/namespaces/%s/leases", url.PathEscape(k.namespace))
		_, cstatus, cerr := k.k8sDo(ctx, http.MethodPost, createPath, lease)
		if cerr != nil {
			return false, cerr
		}
		return leaseWriteResult("create", cstatus)
	}
	if status >= 300 {
		return false, fmt.Errorf("get lease: HTTP %d", status)
	}
	var existing map[string]any
	if err := json.Unmarshal(body, &existing); err != nil {
		return false, err
	}
	spec, _ := existing["spec"].(map[string]any)
	holder, _ := spec["holderIdentity"].(string)
	renewStr, _ := spec["renewTime"].(string)
	renewTime, _ := time.Parse(time.RFC3339Nano, renewStr)
	if holder != "" && holder != k.holderID && now.Sub(renewTime) < 30*time.Second {
		return false, nil
	}
	spec["holderIdentity"] = k.holderID
	spec["leaseDurationSeconds"] = 30
	spec["renewTime"] = stamp
	_, pstatus, perr := k.k8sDo(ctx, http.MethodPut, path, existing)
	if perr != nil {
		return false, perr
	}
	return leaseWriteResult("update", pstatus)
}

func leaseWriteResult(operation string, status int) (bool, error) {
	if status == http.StatusConflict {
		return false, nil
	}
	if status >= 300 {
		return false, fmt.Errorf("%s lease: HTTP %d", operation, status)
	}
	return true, nil
}

var errBridgeTokenMissing = errors.New("bridge token secret not found")

func (k *k8sDriver) lookupBridgeToken(ctx context.Context, name string) (string, error) {
	k.mu.RLock()
	tok := k.bridgeToks[name]
	k.mu.RUnlock()
	if tok != "" {
		return tok, nil
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	path := fmt.Sprintf("/api/v1/namespaces/%s/secrets/airlock-mcp-%s", url.PathEscape(k.namespace), url.PathEscape(name))
	body, status, err := k.k8sDo(ctx, http.MethodGet, path, nil)
	if err != nil {
		return "", fmt.Errorf("read bridge token secret: %w", err)
	}
	if status == http.StatusNotFound {
		return "", errBridgeTokenMissing
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("read bridge token secret: unexpected status %d", status)
	}
	var s struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(body, &s); err != nil {
		return "", fmt.Errorf("decode bridge token secret: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(s.Data[k8sBridgeTokenKey])
	if err != nil || len(raw) == 0 {
		return "", errBridgeTokenMissing
	}
	tok = string(raw)
	k.mu.Lock()
	k.bridgeToks[name] = tok
	k.mu.Unlock()
	return tok, nil
}

func (k *k8sDriver) getOrCreateBridgeToken(ctx context.Context, name string) string {
	if tok, err := k.lookupBridgeToken(ctx, name); err == nil && tok != "" {
		return tok
	}
	return randomHex(24)
}

func (k *k8sDriver) upsert(ctx context.Context, collectionPath, name string, obj map[string]any) error {
	itemPath := collectionPath + "/" + url.PathEscape(name)
	existingBody, status, err := k.k8sDo(ctx, http.MethodGet, itemPath, nil)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound {
		_, cstatus, cerr := k.k8sDo(ctx, http.MethodPost, collectionPath, obj)
		if cerr != nil {
			return cerr
		}
		if cstatus >= 300 {
			return fmt.Errorf("create %s: HTTP %d", itemPath, cstatus)
		}
		return nil
	}
	if status == http.StatusOK {
		var existing map[string]any
		if json.Unmarshal(existingBody, &existing) == nil {
			if emeta, ok := existing["metadata"].(map[string]any); ok {
				if rv, ok := emeta["resourceVersion"].(string); ok && rv != "" {
					if meta, ok := obj["metadata"].(map[string]any); ok {
						meta["resourceVersion"] = rv
					}
				}
			}
			if kind, _ := obj["kind"].(string); kind == "Service" {
				if espec, ok := existing["spec"].(map[string]any); ok {
					if cip, ok := espec["clusterIP"].(string); ok && cip != "" {
						if spec, ok := obj["spec"].(map[string]any); ok {
							spec["clusterIP"] = cip
						}
					}
				}
			}
		}
	}
	_, pstatus, perr := k.k8sDo(ctx, http.MethodPut, itemPath, obj)
	if perr != nil {
		return perr
	}
	if pstatus >= 300 {
		return fmt.Errorf("update %s: HTTP %d", itemPath, pstatus)
	}
	return nil
}

func (k *k8sDriver) cleanupRemoved(ctx context.Context, desired map[string]controlplane.RunnerWorkload) error {
	sel := url.QueryEscape(fmt.Sprintf("%s=%s,%s=%s", k8sManagedByLabel, k8sManagedByValue, k8sPartOfLabel, k8sPartOfValue))
	collections := []string{
		fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments", url.PathEscape(k.namespace)),
		fmt.Sprintf("/api/v1/namespaces/%s/services", url.PathEscape(k.namespace)),
		fmt.Sprintf("/api/v1/namespaces/%s/secrets", url.PathEscape(k.namespace)),
		fmt.Sprintf("/apis/networking.k8s.io/v1/namespaces/%s/networkpolicies", url.PathEscape(k.namespace)),
	}
	for _, col := range collections {
		body, status, err := k.k8sDo(ctx, http.MethodGet, col+"?labelSelector="+sel, nil)
		if err != nil || status >= 300 {
			continue
		}
		var list struct {
			Items []struct {
				Metadata struct {
					Name   string            `json:"name"`
					Labels map[string]string `json:"labels"`
				} `json:"metadata"`
			} `json:"items"`
		}
		if json.Unmarshal(body, &list) != nil {
			continue
		}
		for _, item := range list.Items {
			up := item.Metadata.Labels[k8sUpstreamLabel]
			if _, ok := desired[up]; !ok {
				_, _, _ = k.k8sDo(ctx, http.MethodDelete, col+"/"+url.PathEscape(item.Metadata.Name), nil)
			}
		}
	}
	return nil
}

func (k *k8sDriver) Status(ctx context.Context) map[string]controlplane.UpstreamRuntimeState {
	out := map[string]controlplane.UpstreamRuntimeState{}
	sel := url.QueryEscape(fmt.Sprintf("%s=%s,%s=%s", k8sManagedByLabel, k8sManagedByValue, k8sPartOfLabel, k8sPartOfValue))
	path := fmt.Sprintf("/api/v1/namespaces/%s/pods?labelSelector=%s", url.PathEscape(k.namespace), sel)
	body, status, err := k.k8sDo(ctx, http.MethodGet, path, nil)
	if err != nil || status >= 300 {
		return out
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Status struct {
				Phase                 string `json:"phase"`
				InitContainerStatuses []struct {
					Name  string `json:"name"`
					Ready bool   `json:"ready"`
					State struct {
						Waiting *struct {
							Reason  string `json:"reason"`
							Message string `json:"message"`
						} `json:"waiting"`
						Terminated *struct {
							ExitCode int    `json:"exitCode"`
							Reason   string `json:"reason"`
							Message  string `json:"message"`
						} `json:"terminated"`
					} `json:"state"`
				} `json:"initContainerStatuses"`
				ContainerStatuses []struct {
					Ready        bool `json:"ready"`
					RestartCount int  `json:"restartCount"`
					State        struct {
						Waiting *struct {
							Reason  string `json:"reason"`
							Message string `json:"message"`
						} `json:"waiting"`
						Terminated *struct {
							ExitCode int    `json:"exitCode"`
							Reason   string `json:"reason"`
							Message  string `json:"message"`
						} `json:"terminated"`
					} `json:"state"`
					LastState struct {
						Terminated *struct {
							ExitCode int    `json:"exitCode"`
							Reason   string `json:"reason"`
							Message  string `json:"message"`
						} `json:"terminated"`
					} `json:"lastState"`
				} `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if json.Unmarshal(body, &list) != nil {
		return out
	}
	for _, pod := range list.Items {
		up := pod.Metadata.Labels[k8sUpstreamLabel]
		if up == "" {
			continue
		}
		st := controlplane.UpstreamRuntimeState{Phase: "starting"}
		if len(pod.Status.ContainerStatuses) > 0 {
			cs := pod.Status.ContainerStatuses[0]
			st.ConsecutiveFailures = cs.RestartCount
			if cs.LastState.Terminated != nil {
				code := cs.LastState.Terminated.ExitCode
				st.LastExitCode = &code
			}
			switch {
			case cs.Ready:
				st.Phase = "ready"
				st.PullProgress = 100
			case cs.State.Waiting != nil:
				reason := cs.State.Waiting.Reason
				st.LastError = cs.State.Waiting.Message
				if st.LastError == "" {
					st.LastError = reason
				}
				if strings.Contains(reason, "ImagePull") || reason == "Pulling" {
					st.Phase = "pulling"
				} else if reason == "CrashLoopBackOff" {
					st.Phase = "backoff"
					if cs.LastState.Terminated != nil && cs.LastState.Terminated.Message != "" {
						st.LastError = cs.LastState.Terminated.Message
					}
				}
			case cs.State.Terminated != nil:
				code := cs.State.Terminated.ExitCode
				st.LastExitCode = &code
				st.Phase = "backoff"
				st.LastError = cs.State.Terminated.Message
				if st.LastError == "" && cs.State.Terminated.Reason != "" {
					st.LastError = fmt.Sprintf("%s (exit code %d)", cs.State.Terminated.Reason, code)
				}
			}
		}
		if st.Phase == "starting" {
			for _, ics := range pod.Status.InitContainerStatuses {
				if ics.Ready {
					continue
				}
				if ics.State.Waiting != nil {
					reason := ics.State.Waiting.Reason
					msg := ics.State.Waiting.Message
					if msg == "" {
						msg = reason
					}
					if strings.Contains(reason, "ImagePull") || reason == "Pulling" {
						st.Phase = "pulling"
						st.LastError = msg
					} else if reason == "CrashLoopBackOff" {
						st.Phase = "backoff"
						st.LastError = msg
					}
				} else if ics.State.Terminated != nil && ics.State.Terminated.ExitCode != 0 {
					code := ics.State.Terminated.ExitCode
					st.LastExitCode = &code
					st.Phase = "backoff"
					st.LastError = ics.State.Terminated.Message
					if st.LastError == "" {
						st.LastError = fmt.Sprintf("init container %s exited with code %d", ics.Name, code)
					}
				}
			}
		}
		out[up] = st
	}
	return out
}

func (k *k8sDriver) Logs(ctx context.Context, name string, sinceSeq uint64) (controlplane.RunnerLogs, error) {
	if !validWorkloadName.MatchString(name) {
		return controlplane.RunnerLogs{}, controlplane.ErrUpstreamNotFound
	}
	sel := url.QueryEscape(fmt.Sprintf("%s=%s", k8sUpstreamLabel, name))
	path := fmt.Sprintf("/api/v1/namespaces/%s/pods?labelSelector=%s&limit=1", url.PathEscape(k.namespace), sel)
	body, status, err := k.k8sDo(ctx, http.MethodGet, path, nil)
	if err != nil {
		return controlplane.RunnerLogs{}, err
	}
	if status >= 300 {
		return controlplane.RunnerLogs{}, fmt.Errorf("list pods for %q: HTTP %d", name, status)
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return controlplane.RunnerLogs{}, err
	}
	if len(list.Items) == 0 {
		return controlplane.RunnerLogs{}, nil
	}
	podName := list.Items[0].Metadata.Name
	logPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s/log?tailLines=100", url.PathEscape(k.namespace), url.PathEscape(podName))
	raw, status, err := k.k8sDo(ctx, http.MethodGet, logPath, nil)
	if err != nil {
		return controlplane.RunnerLogs{}, err
	}
	if status >= 300 {
		return controlplane.RunnerLogs{}, fmt.Errorf("read pod logs %q: HTTP %d", podName, status)
	}
	var out controlplane.RunnerLogs
	seq := uint64(0)
	now := time.Now().UTC()
	for line := range strings.SplitSeq(strings.TrimRight(string(raw), "\n"), "\n") {
		if line == "" {
			continue
		}
		seq++
		if seq <= sinceSeq {
			continue
		}
		out.Lines = append(out.Lines, controlplane.RunnerLogLine{
			Seq:  seq,
			Time: now,
			Line: line,
		})
	}
	return out, nil
}

func (k *k8sDriver) currentToken(forceRefresh bool) string {
	k.mu.RLock()
	tok := k.token
	file := k.tokenFile
	age := time.Since(k.tokenReadAt)
	k.mu.RUnlock()
	if file == "" || (!forceRefresh && age < 30*time.Second) {
		return tok
	}
	if b, err := os.ReadFile(file); err == nil {
		fresh := strings.TrimSpace(string(b))
		k.mu.Lock()
		k.token = fresh
		k.tokenReadAt = time.Now()
		k.mu.Unlock()
		return fresh
	}
	return tok
}

func (k *k8sDriver) k8sDo(ctx context.Context, method, path string, payload any) ([]byte, int, error) {
	var bodyBytes []byte
	if payload != nil {
		var err error
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
	}
	doOnce := func(tok string) ([]byte, int, error) {
		var body io.Reader
		if bodyBytes != nil {
			body = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, k.apiServer+path, body)
		if err != nil {
			return nil, 0, err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := k.client.Do(req)
		if err != nil {
			return nil, 0, err
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		return data, resp.StatusCode, err
	}
	data, status, err := doOnce(k.currentToken(false))
	if err == nil && status == http.StatusUnauthorized && k.tokenFile != "" {
		data, status, err = doOnce(k.currentToken(true))
	}
	return data, status, err
}
