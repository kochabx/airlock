package controlplane

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
)

func checkDefaultTLS(cfg *Config) error {
	if cfg.TLS == nil {
		return nil
	}
	for i, raw := range cfg.TLS.Hosts {
		p := normalizeTLSHostPattern(raw)
		if p == "" || strings.ContainsAny(p, " \t\r\n/:") {
			return fmt.Errorf("tls.hosts[%d] %q must be a hostname or *.domain pattern", i, raw)
		}
		if strings.Contains(p, "*") {
			if !strings.HasPrefix(p, "*.") || len(p) <= 2 || strings.Contains(p[2:], "*") {
				return fmt.Errorf("tls.hosts[%d] %q must be a hostname or *.domain pattern", i, raw)
			}
		}
		cfg.TLS.Hosts[i] = p
	}
	return nil
}

func normalizeTLSHostPattern(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

func matchTLSHost(host string, patterns []string) bool {
	if len(patterns) == 0 {
		return true
	}
	h := normalizeTLSHostPattern(host)
	if h == "" {
		return false
	}
	for _, raw := range patterns {
		p := normalizeTLSHostPattern(raw)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".domain"
			if len(h) > len(suffix) && strings.HasSuffix(h, suffix) {
				return true
			}
			continue
		}
		if h == p {
			return true
		}
	}
	return false
}

// ApplyDefaultTLS copies defaults onto u when u is a non-stdio HTTPS upstream
// without its own TLS files and its endpoint host matches defaults.Hosts.
func ApplyDefaultTLS(u *Upstream, defaults *TLS) {
	if u == nil || defaults == nil || u.Transport == broker.TransportStdio {
		return
	}
	if u.TLS != nil && (u.TLS.CAFile != "" || u.TLS.CertFile != "" || u.TLS.KeyFile != "") {
		return
	}
	if defaults.CAFile == "" && defaults.CertFile == "" && defaults.KeyFile == "" {
		return
	}
	ep, err := url.Parse(u.Endpoint)
	if err != nil || ep.Scheme != "https" {
		return
	}
	if !matchTLSHost(ep.Hostname(), defaults.Hosts) {
		return
	}
	u.TLS = &TLS{CAFile: defaults.CAFile, CertFile: defaults.CertFile, KeyFile: defaults.KeyFile}
}

func checkTLSPaths(base, label string, t *TLS) error {
	if t == nil {
		return nil
	}
	if len(t.Hosts) > 0 {
		return fmt.Errorf("%s: hosts is only supported on top-level tls", label)
	}
	if (t.CertFile == "") != (t.KeyFile == "") {
		return fmt.Errorf("%s: certFile and keyFile must be set together", label)
	}
	for _, field := range []*string{&t.CAFile, &t.CertFile, &t.KeyFile} {
		if *field != "" {
			*field = relative(base, *field)
		}
	}
	return nil
}
