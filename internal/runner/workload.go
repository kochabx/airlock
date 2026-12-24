package runner

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/netguard"
)

var sharedProxyTransport = func() *http.Transport {
	tr := netguard.NewTransport(netguard.TransportOptions{})
	tr.MaxIdleConns = 128
	tr.MaxIdleConnsPerHost = 64
	tr.IdleConnTimeout = 90 * time.Second
	return tr
}()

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

var errInvalidWorkloads = errors.New("invalid runner workloads")

func validateWorkloads(workloads []controlplane.RunnerWorkload, checkName, supportsK8s bool) error {
	if len(workloads) > defaultMaxWorkloads {
		return fmt.Errorf("%w: too many workloads (%d > %d)", errInvalidWorkloads, len(workloads), defaultMaxWorkloads)
	}
	for _, w := range workloads {
		if checkName && !validWorkloadName.MatchString(w.Name) {
			return fmt.Errorf("%w: invalid workload name %q", errInvalidWorkloads, w.Name)
		}
		if len(w.EgressAllow) > 0 {
			if !supportsK8s {
				return fmt.Errorf("%w: workload %q: egressAllow requires a Kubernetes runner", errInvalidWorkloads, w.Name)
			}
			if w.Network != "isolated" {
				return fmt.Errorf("%w: workload %q: egressAllow is only supported when network=isolated", errInvalidWorkloads, w.Name)
			}
			if len(w.EgressAllow) > 32 {
				return fmt.Errorf("%w: workload %q: too many egressAllow entries (%d > 32)", errInvalidWorkloads, w.Name,
					len(w.EgressAllow))
			}
			for _, raw := range w.EgressAllow {
				if _, err := controlplane.ParseEgressRule(raw); err != nil {
					return fmt.Errorf("%w: workload %q: %w", errInvalidWorkloads, w.Name, err)
				}
			}
		}
		if len(w.Mounts) > 0 {
			if !supportsK8s {
				return fmt.Errorf("%w: workload %q: mounts requires a Kubernetes runner", errInvalidWorkloads, w.Name)
			}
			if err := controlplane.ValidateRunnerMounts(w.Mounts); err != nil {
				return fmt.Errorf("%w: workload %q: mounts: %w", errInvalidWorkloads, w.Name, err)
			}
		}
	}
	return nil
}

func normalizeWorkloadEnv(extra map[string]string) map[string]string {
	envMap := map[string]string{
		"HOME":             "/tmp",
		"XDG_CACHE_HOME":   "/tmp/.cache",
		"UV_CACHE_DIR":     "/tmp/.uv",
		"NPM_CONFIG_CACHE": "/tmp/.npm",
	}
	maps.Copy(envMap, extra)
	return envMap
}

func newReverseProxy(targetURL, path, bearerToken string) (*httputil.ReverseProxy, error) {
	target, err := url.Parse(targetURL)
	if err != nil {
		return nil, fmt.Errorf("invalid workload target: %w", err)
	}
	if path == "" {
		path = "/mcp"
	}
	return &httputil.ReverseProxy{
		Transport: sharedProxyTransport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = path
			if bearerToken != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+bearerToken)
			} else {
				pr.Out.Header.Del("Authorization")
			}
		},
	}, nil
}
