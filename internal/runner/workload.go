package runner

import (
	"fmt"
	"maps"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/kochabx/airlock/internal/broker/controlplane"
)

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

func validateWorkloads(workloads []controlplane.RunnerWorkload, allowHostNetwork, checkName bool) error {
	if len(workloads) > defaultMaxWorkloads {
		return fmt.Errorf("too many workloads (%d > %d)", len(workloads), defaultMaxWorkloads)
	}
	for _, w := range workloads {
		if checkName && !validWorkloadName.MatchString(w.Name) {
			return fmt.Errorf("invalid workload name %q", w.Name)
		}
		if w.Network == "host" && !allowHostNetwork {
			return fmt.Errorf("workload %q: network=host is disabled by runner policy", w.Name)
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
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = path
			if bearerToken != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+bearerToken)
			}
		},
	}, nil
}
