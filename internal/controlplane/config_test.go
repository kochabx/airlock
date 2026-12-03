package controlplane

import (
	"path/filepath"
	"testing"
)

func TestExampleConfigsLoad(t *testing.T) {
	for _, name := range []string{"airlock.example.yaml", "airlock.http.example.yaml", "airlock.production.example.yaml"} {
		t.Run(name, func(t *testing.T) {
			cfg, err := Load(filepath.Join("..", "..", "config", name))
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg.Tools) == 0 || len(cfg.Files()) < 3 {
				t.Fatalf("incomplete config %+v", cfg.Files())
			}
		})
	}
}

func TestServerRules(t *testing.T) {
	for name, b := range map[string]Upstream{
		"http credential over plain http": {Transport: "http", Endpoint: "http://x.example/mcp", Secret: SecretFromEnv("T")},
		"user info in URL":                {Transport: "http", Endpoint: "https://u:p@x.example/mcp"},
		"relative stdio command":          {Transport: "stdio", Command: "server"},
		"header without credential":       {Transport: "http", Endpoint: "https://x.example/mcp", Header: "X-Token"},
		"cookie header":                   {Transport: "http", Endpoint: "https://x.example/mcp", Header: "Cookie", SecretRef: "env:x"},
		"cert without key":                {Transport: "http", Endpoint: "https://x.example/mcp", CertFile: "c.pem"},
		"client cert over plain http":     {Transport: "http", Endpoint: "http://x.example/mcp", CertFile: "c.pem", KeyFile: "k.pem"},
	} {
		if err := checkUpstream("/etc", name, &b, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDownstreamTLSRequirements(t *testing.T) {
	plain := Upstream{Transport: "http", Endpoint: "http://mcp.internal:8080/mcp"}
	tlsOnly := Upstream{Transport: "http", Endpoint: "https://mcp.internal/mcp"}
	mutual := Upstream{Transport: "http", Endpoint: "https://mcp.internal/mcp", CertFile: "c.pem", KeyFile: "k.pem"}
	loopback := Upstream{Transport: "http", Endpoint: "http://127.0.0.1:8080/mcp"}
	stdio := Upstream{Transport: "stdio", Command: "/bin/true"}
	for _, c := range []struct {
		name    string
		inbound *TLS
		server  Upstream
		ok      bool
	}{
		{"no requirement allows plaintext", &TLS{}, plain, true},
		{"tls rejects plaintext", &TLS{RequireDownstreamTLS: true}, plain, false},
		{"tls accepts https", &TLS{RequireDownstreamTLS: true}, tlsOnly, true},
		{"mtls rejects https without cert", &TLS{RequireDownstreamMTLS: true}, tlsOnly, false},
		{"mtls rejects plaintext", &TLS{RequireDownstreamMTLS: true}, plain, false},
		{"mtls accepts client cert", &TLS{RequireDownstreamMTLS: true}, mutual, true},
		{"loopback exempt", &TLS{RequireDownstreamTLS: true, RequireDownstreamMTLS: true}, loopback, true},
		{"stdio exempt", &TLS{RequireDownstreamMTLS: true}, stdio, true},
	} {
		s := c.server
		if err := checkUpstream("/etc", "s", &s, c.inbound); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", c.name, err)
		}
	}
	s := mutual
	if err := checkUpstream("/etc/airlock", "s", &s, nil); err != nil || s.CertFile != "/etc/airlock/c.pem" || s.KeyFile != "/etc/airlock/k.pem" {
		t.Fatalf("paths not resolved: %v %+v", err, s)
	}
}

func TestRedisTLSRules(t *testing.T) {
	for name, c := range map[string]struct {
		redis string
		ok    bool
	}{
		"tls with mtls":       {"redis:\n  address: r.internal:6379\n  tls: true\n  caFile: ca.pem\n  certFile: c.pem\n  keyFile: k.pem\n", true},
		"cert without key":    {"redis:\n  address: r.internal:6379\n  tls: true\n  certFile: c.pem\n", false},
		"files without tls":   {"redis:\n  address: r.internal:6379\n  caFile: ca.pem\n", false},
		"plain redis allowed": {"redis:\n  address: r.internal:6379\n", true},
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + c.redis, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
		if err == nil && cfg.Redis.CAFile != "" && cfg.Redis.CAFile != filepath.Join(dir, "ca.pem") {
			t.Errorf("%s: caFile not resolved: %s", name, cfg.Redis.CAFile)
		}
	}
}

func TestReviewerOnlyFields(t *testing.T) {
	for name, c := range map[string]struct {
		extra string
		ok    bool
	}{
		"reviewer totp":              {"reviewers:\n  - {subject: alice, roles: [sre], totpSecret: '${ALICE_TOTP}', larkOpenId: ou_1}\napproval: {requireTotp: true}\n", true},
		"agent identity with totp":   {"identities:\n  - {token: '${T}', subject: bot, totpSecret: '${X}'}\n", false},
		"requireTotp without secret": {"reviewers:\n  - {token: '${R}', subject: alice}\napproval: {requireTotp: true}\n", false},
		"signed slack":               {"approval:\n  notify: [{type: slack, url: '${U}', secret: '${S}'}]\n", false},
		"signed feishu":              {"approval:\n  notify: [{type: feishu, url: '${U}', secret: '${S}'}]\n", true},
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + c.extra, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestConsoleSSOSettings(t *testing.T) {
	const base = "oidc:\n  issuer: https://idp.example\n  audience: airlock\n  jwksUrl: https://idp.example/jwks\n"
	for name, c := range map[string]struct {
		extra string
		ok    bool
	}{
		"no sso":              {"", true},
		"https callback":      {"  uiClientId: console\n  uiRedirectUrl: https://gw.example/ui/auth/callback\n  uiScopes: [profile]\n  uiSessionKey: '${K}'\n", true},
		"loopback http":       {"  uiClientId: console\n  uiRedirectUrl: http://127.0.0.1:8080/ui/auth/callback\n", true},
		"remote http":         {"  uiClientId: console\n  uiRedirectUrl: http://gw.example/ui/auth/callback\n", false},
		"wrong path":          {"  uiClientId: console\n  uiRedirectUrl: https://gw.example/callback\n", false},
		"query in callback":   {"  uiClientId: console\n  uiRedirectUrl: https://gw.example/ui/auth/callback?x=1\n", false},
		"missing redirect":    {"  uiClientId: console\n", false},
		"settings without id": {"  uiSessionKey: '${K}'\n", false},
		"redirect without id": {"  uiRedirectUrl: https://gw.example/ui/auth/callback\n", false},
		"empty scope":         {"  uiClientId: console\n  uiRedirectUrl: https://gw.example/ui/auth/callback\n  uiScopes: ['']\n", false},
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + base + c.extra, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestAdminListen(t *testing.T) {
	for name, c := range map[string]struct {
		extra string
		ok    bool
	}{
		"split dev ports":        {"listen: 127.0.0.1:8080\nadminListen: 127.0.0.1:8081\n", true},
		"split production ports": {"listen: 0.0.0.0:8443\nadminListen: 0.0.0.0:9443\nmetrics: {listen: '127.0.0.1:9464'}\n", true},
		"different hosts":        {"listen: 10.0.0.1:8080\nadminListen: 127.0.0.1:8080\n", true},
		"same as listen":         {"listen: 127.0.0.1:8080\nadminListen: 127.0.0.1:8080\n", false},
		"wildcard collides":      {"listen: 0.0.0.0:8080\nadminListen: 127.0.0.1:8080\n", false},
		"empty host collides":    {"listen: ':8080'\nadminListen: 127.0.0.1:8080\n", false},
		"localhost collides":     {"listen: localhost:8080\nadminListen: 127.0.0.1:8080\n", false},
		"same as metrics":        {"listen: 127.0.0.1:8080\nadminListen: 127.0.0.1:9464\nmetrics: {listen: '0.0.0.0:9464'}\n", false},
		"needs listen":           {"adminListen: 127.0.0.1:8081\n", false},
		"not host:port":          {"listen: 127.0.0.1:8080\nadminListen: admin\n", false},
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + c.extra, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + "listen: 127.0.0.1:8080\n", "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
	t.Setenv("AIRLOCK_ADMIN_LISTEN", "127.0.0.1:8081")
	if cfg, err := Load(filepath.Join(dir, "airlock.yaml")); err != nil || cfg.AdminListen != "127.0.0.1:8081" {
		t.Fatalf("AIRLOCK_ADMIN_LISTEN: %v %q", err, cfg.AdminListen)
	}
}

func TestReviewURL(t *testing.T) {
	for value, ok := range map[string]bool{
		"https://gw.example:9443/ui/": true, "http://127.0.0.1:8081/ui/?tab=approvals": true,
		"gw.example/ui/": false, "javascript:alert(1)": false, "ftp://gw.example/ui/": false, "https://user:pw@gw.example/ui/": false,
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + "approval: {reviewUrl: '" + value + "'}\n", "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != ok {
			t.Errorf("%s: err = %v", value, err)
		}
	}
}
