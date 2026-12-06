package controlplane

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestExampleConfigsLoad(t *testing.T) {
	for _, name := range []string{"local-stdio", "http-grafana", "k8s-mcp", "production"} {
		t.Run(name, func(t *testing.T) {
			cfg, err := Load(filepath.Join("..", "..", "examples", name, "airlock.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg.Tools)+len(cfg.Rules) == 0 || len(cfg.Files()) < 3 {
				t.Fatalf("incomplete config %+v", cfg.Files())
			}
		})
	}
}

// These are security invariants of the shipped production profiles, not just
// parsing checks: no future tool can silently become a read operation.
func TestProductionProfileBoundaries(t *testing.T) {
	for _, name := range []string{"http-grafana", "k8s-mcp", "production"} {
		t.Run(name, func(t *testing.T) {
			cfg, err := Load(filepath.Join("..", "..", "examples", name, "airlock.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Environment != "production" || cfg.TLS == nil || !cfg.TLS.RequireDownstreamTLS || cfg.Listen == cfg.AdminListen {
				t.Fatal("profile must isolate management and require TLS")
			}
			if cfg.Storage.Mode != StoragePostgres || cfg.Storage.Postgres == nil || !cfg.Approval.RequireEncryption || cfg.Approval.EncryptionKey.IsZero() || cfg.Console.SessionKey.IsZero() {
				t.Fatal("profile must persist and encrypt shared identity/approval state")
			}
			if r := cfg.Storage.Redis; r == nil || !r.TLS || r.Password.IsZero() {
				t.Fatal("profile must use authenticated TLS Redis")
			}
			for _, rule := range cfg.Rules {
				if rule.Access != "read" || len(rule.Roles) == 0 {
					t.Fatal("baseline must only expose explicitly authorized read tools")
				}
				for _, match := range rule.Match {
					if strings.ContainsAny(match, "*?[") {
						t.Fatalf("tool whitelist contains wildcard %q", match)
					}
				}
				if rule.Upstream == "k8s" && (rule.Scope != "namespace" || rule.ParamLocks["namespace"] != "orders" || rule.SecretRef != "") {
					t.Fatal("Kubernetes baseline must lock namespace and leave cluster credentials to MCP")
				}
			}
		})
	}
}

func TestDeploymentConfigsLoad(t *testing.T) {
	for _, path := range []string{"charts/values.yaml"} {
		t.Run(path, func(t *testing.T) {
			file, err := os.Open(filepath.Join("..", "..", path))
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			var document struct {
				Config map[string]string `yaml:"config"`
				Data   map[string]string `yaml:"data"`
			}
			if err := yaml.NewDecoder(file).Decode(&document); err != nil {
				t.Fatal(err)
			}
			files := document.Config
			if files == nil {
				files = document.Data
			}
			dir := writeFiles(t, files)
			cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Storage.Mode != StoragePostgres || cfg.Approval.EncryptionKey.IsZero() || cfg.Console.SessionKey.IsZero() {
				t.Fatal("deployment must configure persistent accounts, TOTP encryption and console sessions")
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
		"tls with mtls":       {"  redis:\n    address: r.internal:6379\n    tls: true\n    caFile: ca.pem\n    certFile: c.pem\n    keyFile: k.pem\n", true},
		"cert without key":    {"  redis:\n    address: r.internal:6379\n    tls: true\n    certFile: c.pem\n", false},
		"files without tls":   {"  redis:\n    address: r.internal:6379\n    caFile: ca.pem\n", false},
		"plain redis allowed": {"  redis:\n    address: r.internal:6379\n", true},
	} {
		t.Setenv("AIRLOCK_TEST_DSN", "postgres://db/airlock")
		pg := "storage:\n  mode: postgres\n  postgres: {dsn: '${AIRLOCK_TEST_DSN}'}\n"
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + pg + c.redis, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
		if err == nil && cfg.Storage.Redis.CAFile != "" && cfg.Storage.Redis.CAFile != filepath.Join(dir, "ca.pem") {
			t.Errorf("%s: caFile not resolved: %s", name, cfg.Storage.Redis.CAFile)
		}
	}
}

func TestRemovedIdentityKeys(t *testing.T) {
	for _, extra := range []string{
		"identities:\n  - {token: '${T}', subject: bot}\n",
		"reviewers:\n  - {subject: alice, roles: [sre], totpSecret: '${ALICE_TOTP}', larkOpenId: ou_1}\n",
		"adminToken: '${A}'\n",
		"approval: {requireTotp: true}\n",
		oidcGroups + "  rolesClaim: realm_access.roles\n",
		oidcGroups + "  tenantClaim: tenant\n",
		oidcGroups + "  ui:\n    clientId: console\n    redirectUrl: https://gw.example/ui/auth/callback\n    sessionKey: '${K}'\n",
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + extra, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); err == nil || !strings.Contains(err.Error(), "was removed") {
			t.Errorf("%q: %v", extra, err)
		}
	}
}

func TestNotifySigning(t *testing.T) {
	for name, c := range map[string]struct {
		extra string
		ok    bool
	}{
		"signed slack":  {"approval:\n  notify: [{type: slack, url: '${U}', secret: '${S}'}]\n", false},
		"signed feishu": {"approval:\n  notify: [{type: feishu, url: '${U}', secret: '${S}'}]\n", true},
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + c.extra, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// oidcGroups is the smallest valid oidc block.
const oidcGroups = "oidc:\n  issuer: https://idp.example\n  audience: airlock\n  jwksUrl: https://idp.example/jwks\n" +
	"  groups:\n    ops: {roles: [sre]}\n"

// sqliteStore satisfies HTTP mode's persistent account store.
const sqliteStore = "storage: {mode: sqlite, path: plans.db}\n"

func TestConsoleSSOSettings(t *testing.T) {
	const base = oidcGroups
	for name, c := range map[string]struct {
		extra string
		ok    bool
	}{
		"no sso":               {"", true},
		"https callback":       {"  ui:\n    clientId: console\n    redirectUrl: https://gw.example/ui/auth/callback\n    scopes: [profile]\n", true},
		"loopback http":        {"  ui:\n    clientId: console\n    redirectUrl: http://127.0.0.1:8080/ui/auth/callback\n", true},
		"remote http":          {"  ui:\n    clientId: console\n    redirectUrl: http://gw.example/ui/auth/callback\n", false},
		"wrong path":           {"  ui:\n    clientId: console\n    redirectUrl: https://gw.example/callback\n", false},
		"query in callback":    {"  ui:\n    clientId: console\n    redirectUrl: https://gw.example/ui/auth/callback?x=1\n", false},
		"missing redirect":     {"  ui:\n    clientId: console\n", false},
		"settings without id":  {"  ui:\n    scopes: [profile]\n", false},
		"redirect without id":  {"  ui:\n    redirectUrl: https://gw.example/ui/auth/callback\n", false},
		"empty scope":          {"  ui:\n    clientId: console\n    redirectUrl: https://gw.example/ui/auth/callback\n    scopes: ['']\n", false},
		"mcp resource":         {"  resource: https://gw.example/mcp\n", true},
		"remote http resource": {"  resource: http://gw.example/mcp\n", false},
		"resource with query":  {"  resource: https://gw.example/mcp?x=1\n", false},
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
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + sqliteStore + c.extra, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + sqliteStore + "listen: 127.0.0.1:8080\n", "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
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

func TestOAuthCredentialRules(t *testing.T) {
	for name, c := range map[string]struct {
		oauth string
		ok    bool
	}{
		"token exchange":         {"{tokenUrl: 'https://idp.example/token', subjectTokenFile: sa-token, audience: k8s-mcp}", true},
		"client credentials":     {"{tokenUrl: 'https://idp.example/token', clientId: airlock, clientSecret: '${OAUTH_SECRET}', scope: [read]}", true},
		"loopback http":          {"{tokenUrl: 'http://127.0.0.1:8080/token', clientId: airlock}", true},
		"plaintext remote":       {"{tokenUrl: 'http://idp.example/token', clientId: airlock}", false},
		"no client or subject":   {"{tokenUrl: 'https://idp.example/token'}", false},
		"secret without client":  {"{tokenUrl: 'https://idp.example/token', subjectTokenFile: t, clientSecret: '${OAUTH_SECRET}'}", false},
		"missing token endpoint": {"{clientId: airlock}", false},
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + "secrets:\n  oauth:\n    k8s: " + c.oauth + "\n", "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
		if f := cfg.Secrets.OAuth["k8s"].SubjectTokenFile; err == nil && f != "" && f != filepath.Join(dir, "sa-token") {
			t.Errorf("%s: subjectTokenFile not resolved: %s", name, f)
		}
	}
}

func TestAgentSettings(t *testing.T) {
	for name, c := range map[string]struct {
		extra string
		ok    bool
	}{
		"omitted":             {"", true},
		"search":              {"agent: {discovery: {mode: search, alwaysList: ['k8s.pods_*'], maxResults: 10}}\n", true},
		"full":                {"agent: {discovery: {mode: full, compactDescriptions: true}}\n", true},
		"artifact":            {"agent: {responses: {largeResults: {mode: artifact, thresholdBytes: 8192}}}\n", true},
		"loop guard":          {"agent: {calls: {loopGuard: true}}\n", true},
		"unknown mode":        {"agent: {discovery: {mode: lazy}}\n", false},
		"alwaysList in full":  {"agent: {discovery: {alwaysList: ['k8s.*']}}\n", false},
		"maxResults in full":  {"agent: {discovery: {mode: full, maxResults: 5}}\n", false},
		"bad glob":            {"agent: {discovery: {mode: search, alwaysList: ['k8s.[']}}\n", false},
		"too many results":    {"agent: {discovery: {mode: search, maxResults: 100}}\n", false},
		"threshold inline":    {"agent: {responses: {largeResults: {thresholdBytes: 8192}}}\n", false},
		"threshold too small": {"agent: {responses: {largeResults: {mode: artifact, thresholdBytes: 100}}}\n", false},
		"threshold too big":   {"agent: {responses: {largeResults: {mode: artifact, thresholdBytes: 2097152}}}\n", false},
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + c.extra, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestAgentDefaults(t *testing.T) {
	dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
	cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Agent
	if a.Discovery.Search() || a.Discovery.CompactDescriptions || a.Responses.LargeResults.Artifacts() ||
		a.Responses.LargeResults.Threshold() != DefaultLargeResultBytes || a.Calls.LoopGuard || len(a.Calls.Composites) != 0 {
		t.Fatalf("omitted agent section is not all off: %+v", a)
	}
}

func TestStdioIdentity(t *testing.T) {
	for name, c := range map[string]struct {
		file string
		ok   bool
	}{
		"nested":        {mainFile, true},
		"missing agent": {strings.Replace(mainFile, ", agent: a", "", 1), false},
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": c.file, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestProductionSharedReadLimits(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "examples", "production", "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]struct {
		scope             string
		concurrency, rate int
	}{"k8s": {"namespace", 8, 5}, "grafana": {"upstream", 4, 2}}
	seen := map[string]bool{}
	for _, rule := range cfg.Rules {
		want, ok := expected[rule.Upstream]
		if !ok {
			continue
		}
		seen[rule.Upstream] = true
		if rule.Timeout != 20 || rule.Retries != 1 || rule.MaxBytes != 262144 || rule.MaxLines != 300 ||
			rule.Access != "read" || !slices.Equal(rule.Roles, []string{"observer", "sre"}) ||
			rule.Scope != want.scope || rule.Concurrency != want.concurrency || rule.Rate != want.rate {
			t.Errorf("unexpected %s rule: %+v", rule.Upstream, rule)
		}
	}
	if len(seen) != len(expected) {
		t.Fatalf("missing rules: %v", seen)
	}
}
