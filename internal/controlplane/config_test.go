package controlplane

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestExampleConfigsLoad(t *testing.T) {
	for _, name := range []string{"local-stdio", "kubernetes"} {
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
	for _, name := range []string{"kubernetes"} {
		t.Run(name, func(t *testing.T) {
			cfg, err := Load(filepath.Join("..", "..", "examples", name, "airlock.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Environment != "production" || cfg.Listen == cfg.AdminListen {
				t.Fatal("profile must isolate management")
			}
			for name, u := range cfg.Upstreams {
				if !strings.HasPrefix(u.Endpoint, "https://") || u.CAFile == "" {
					t.Fatalf("upstream %s must use https with a pinned CA", name)
				}
			}
			if cfg.Storage.Mode != StoragePostgres || cfg.Storage.Postgres == nil || !cfg.Approval.RequireEncryption || cfg.Approval.EncryptionKey.IsZero() || cfg.Console.SessionKey.IsZero() {
				t.Fatal("profile must persist and encrypt shared identity/approval state")
			}
			if r := cfg.Storage.Redis; r == nil || !r.TLS || r.Password.IsZero() {
				t.Fatal("profile must use authenticated TLS Redis")
			}
			for _, tool := range cfg.Tools {
				if tool.Access != "read" || len(tool.Roles) == 0 {
					t.Fatalf("explicit tool %s must be an authorized read tool", tool.Name)
				}
				if tool.Upstream == "k8s" && tool.Scope != "namespace" {
					t.Fatalf("Kubernetes tool %s must be namespace-scoped", tool.Name)
				}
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
				// Namespace scope applies each account's namespace grants; a
				// profile may also pin one namespace with paramLocks.
				if rule.Upstream == "k8s" && (rule.Scope != "namespace" || rule.SecretRef != "") {
					t.Fatal("Kubernetes baseline must be namespace-scoped and leave cluster credentials to MCP")
				}
			}
		})
	}
}

// TestDeploymentConfigsLoad loads each chart profile's built-in airlock.yaml
// with the chart's default upstreams and exports.
func TestDeploymentConfigsLoad(t *testing.T) {
	file, err := os.Open(filepath.Join("..", "..", "charts", "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var document struct {
		Config map[string]string `yaml:"config"`
	}
	if err := yaml.NewDecoder(file).Decode(&document); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(document.Config["airlock.yaml"]) != "" {
		t.Fatal("values.yaml config.airlock.yaml must stay empty so the profile's built-in file applies")
	}
	for profile, mode := range map[string]string{"ha": StoragePostgres, "standalone": StorageSQLite} {
		t.Run(profile, func(t *testing.T) {
			main, err := os.ReadFile(filepath.Join("..", "..", "charts", "files", "airlock-"+profile+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			files := maps.Clone(document.Config)
			files["airlock.yaml"] = string(main)
			cfg, err := Load(filepath.Join(writeFiles(t, files), "airlock.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Storage.Mode != mode || !cfg.Approval.RequireEncryption || cfg.Console.SessionKey.IsZero() || cfg.AdminListen == "" {
				t.Fatal("deployment must configure persistent accounts, TOTP encryption, console sessions and a management port")
			}
			if profile == "standalone" && !strings.HasPrefix(cfg.Storage.Path, "/var/lib/airlock/") {
				t.Fatalf("standalone database %q must be on the chart's volume", cfg.Storage.Path)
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

// tls in airlock.yaml is the default client TLS for https upstreams: one
// that sets none of caFile/certFile/keyFile takes all three; one that sets
// any keeps only its own; http and stdio upstreams never get them.
func TestUpstreamTLSDefaults(t *testing.T) {
	defaults := &TLS{CAFile: "/etc/mcp/ca.crt", CertFile: "/etc/mcp/tls.crt", KeyFile: "/etc/mcp/tls.key"}
	for _, c := range []struct {
		name          string
		server        Upstream
		defaults      *TLS
		ca, cert, key string
	}{
		{"https inherits all", Upstream{Transport: "http", Endpoint: "https://mcp.internal/mcp"}, defaults,
			"/etc/mcp/ca.crt", "/etc/mcp/tls.crt", "/etc/mcp/tls.key"},
		{"own CA wins whole", Upstream{Transport: "http", Endpoint: "https://other/mcp", CAFile: "/etc/other/ca.crt"}, defaults,
			"/etc/other/ca.crt", "", ""},
		{"own client cert wins whole", Upstream{Transport: "http", Endpoint: "https://other/mcp", CertFile: "c.pem", KeyFile: "k.pem"}, defaults,
			"", "/etc/c.pem", "/etc/k.pem"},
		{"http stays plaintext", Upstream{Transport: "http", Endpoint: "http://127.0.0.1:8080/mcp"}, defaults, "", "", ""},
		{"stdio untouched", Upstream{Transport: "stdio", Command: "/bin/true"}, defaults, "", "", ""},
		{"no tls block", Upstream{Transport: "http", Endpoint: "https://mcp.internal/mcp"}, nil, "", "", ""},
	} {
		s := c.server
		if err := checkUpstream("/etc", "s", &s, c.defaults); err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if s.CAFile != c.ca || s.CertFile != c.cert || s.KeyFile != c.key {
			t.Errorf("%s: got %q %q %q", c.name, s.CAFile, s.CertFile, s.KeyFile)
		}
	}
}

func TestRedisCADefault(t *testing.T) {
	tls := &TLS{CAFile: "/etc/mcp/ca.crt", CertFile: "/etc/mcp/tls.crt", KeyFile: "/etc/mcp/tls.key"}
	for _, c := range []struct {
		name  string
		redis Redis
		tls   *TLS
		ca    string
	}{
		{"inherits tls.caFile", Redis{Address: "r:6379", TLS: true}, tls, "/etc/mcp/ca.crt"},
		{"own caFile wins", Redis{Address: "r:6379", TLS: true, CAFile: "/etc/redis/ca.crt"}, tls, "/etc/redis/ca.crt"},
		{"plaintext stays plaintext", Redis{Address: "r:6379"}, tls, ""},
		{"no tls block", Redis{Address: "r:6379", TLS: true}, nil, ""},
	} {
		r := c.redis
		cfg := &Config{TLS: c.tls, Storage: Storage{Mode: StoragePostgres, Postgres: &Postgres{DSN: SecretFromEnv("AIRLOCK_TEST_DSN")}, Redis: &r}}
		if err := checkStorage(cfg); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if r.CAFile != c.ca || r.CertFile != "" {
			t.Errorf("%s: got ca %q cert %q", c.name, r.CAFile, r.CertFile)
		}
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
		"omitted":                   {"", true},
		"search":                    {"agent: {discovery: {mode: search, alwaysList: ['k8s.pods_*'], maxResults: 10}}\n", true},
		"full":                      {"agent: {discovery: {mode: full, compactDescriptions: true}}\n", true},
		"artifact":                  {"agent: {responses: {largeResults: {mode: artifact, thresholdBytes: 8192}}}\n", true},
		"loop guard":                {"agent: {calls: {loopGuard: true}}\n", true},
		"unknown mode":              {"agent: {discovery: {mode: lazy}}\n", false},
		"alwaysList in full":        {"agent: {discovery: {alwaysList: ['k8s.*']}}\n", false},
		"maxResults in full":        {"agent: {discovery: {mode: full, maxResults: 5}}\n", false},
		"bad glob":                  {"agent: {discovery: {mode: search, alwaysList: ['k8s.[']}}\n", false},
		"too many results":          {"agent: {discovery: {mode: search, maxResults: 100}}\n", false},
		"response budget":           {"agent: {responses: {maxResponseBytes: 2097152}}\n", true},
		"response budget too small": {"agent: {responses: {maxResponseBytes: 100}}\n", false},
		"threshold inline":          {"agent: {responses: {largeResults: {thresholdBytes: 8192}}}\n", false},
		"threshold too small":       {"agent: {responses: {largeResults: {mode: artifact, thresholdBytes: 100}}}\n", false},
		"threshold too big":         {"agent: {responses: {largeResults: {mode: artifact, thresholdBytes: 2097152}}}\n", false},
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
	cfg, err := Load(filepath.Join("..", "..", "examples", "kubernetes", "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]string{"k8s": "namespace", "grafana": "upstream"}
	seen := map[string]bool{}
	for _, rule := range cfg.Rules {
		want, ok := expected[rule.Upstream]
		if !ok {
			continue
		}
		seen[rule.Upstream] = true
		concurrency := 0
		if slices.Contains(rule.Match, "query_prometheus") {
			concurrency = 4
		}
		if rule.Timeout != 20 || rule.Retries != 1 || rule.MaxBytes != 262144 || rule.MaxLines != 0 || rule.CacheSeconds != 5 ||
			rule.Access != "read" || !slices.Equal(rule.Roles, []string{"readonly"}) ||
			rule.Scope != want || rule.Concurrency != concurrency || rule.Rate != 0 {
			t.Errorf("unexpected %s rule: %+v", rule.Upstream, rule)
		}
	}
	if len(seen) != len(expected) {
		t.Fatalf("missing rules: %v", seen)
	}
}

// The tls block is loaded with the rest of the config: paths resolve, the
// production upstreams inherit the client certificate, and a certificate
// without its key is refused.
func TestTLSBlock(t *testing.T) {
	for _, v := range []string{"AIRLOCK_CONSOLE_SESSION_KEY", "AIRLOCK_PLANS_DSN", "AIRLOCK_PLANS_KEY", "AIRLOCK_REDIS_PASSWORD", "GRAFANA_MCP_TOKEN"} {
		t.Setenv(v, "x")
	}
	files := map[string]string{}
	for _, name := range []string{"airlock.yaml", "upstreams.yaml", "exports.yaml"} {
		body, err := os.ReadFile(filepath.Join("..", "..", "examples", "kubernetes", name))
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(body)
	}
	base := files["airlock.yaml"]
	start, end := strings.Index(base, "tls:\n"), strings.Index(base, "console:\n")
	if start < 0 || end < start {
		t.Fatal("production example has no tls section before console")
	}
	for name, c := range map[string]struct {
		tls  string
		ok   bool
		cert string
	}{
		"relative paths":   {tls: "tls:\n  caFile: ca.crt\n  certFile: tls.crt\n  keyFile: tls.key\n", ok: true, cert: "tls.crt"},
		"no tls block":     {tls: "", ok: true},
		"cert without key": {tls: "tls:\n  certFile: tls.crt\n"},
	} {
		t.Run(name, func(t *testing.T) {
			set := maps.Clone(files)
			set["airlock.yaml"] = base[:start] + c.tls + base[end:]
			dir := writeFiles(t, set)
			cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
			if (err == nil) != c.ok {
				t.Fatalf("err = %v", err)
			}
			if err != nil {
				return
			}
			want := ""
			if c.cert != "" {
				want = filepath.Join(dir, c.cert)
			}
			if got := cfg.Upstreams["k8s"].CertFile; got != want {
				t.Fatalf("k8s certFile = %q, want %q", got, want)
			}
		})
	}
}

// The host bundle (Airlock outside Kubernetes, behind Caddy) must load, keep
// Airlock off public interfaces, reach the Gateway with mTLS, and expose the
// same tools as the production example.
func TestHostBundle(t *testing.T) {
	for _, v := range []string{"AIRLOCK_CONSOLE_SESSION_KEY", "AIRLOCK_PLANS_KEY", "GRAFANA_MCP_TOKEN"} {
		t.Setenv(v, "x")
	}
	dir := filepath.Join("..", "..", "deploy", "airlock-host")
	cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{cfg.Listen, cfg.AdminListen} {
		host, _, _ := strings.Cut(addr, ":")
		if !Loopback(host) {
			t.Fatalf("%s must listen on loopback behind Caddy", addr)
		}
	}
	for name, u := range cfg.Upstreams {
		if !strings.HasPrefix(u.Endpoint, "https://") || u.CAFile == "" || u.CertFile == "" {
			t.Fatalf("upstream %s must reach the Gateway with mTLS", name)
		}
	}
	if cfg.Storage.Mode != StorageSQLite || !cfg.Approval.RequireEncryption || cfg.Console.SessionKey.IsZero() {
		t.Fatal("host bundle must persist and encrypt approval state")
	}
	ours, err := os.ReadFile(filepath.Join(dir, "exports.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := os.ReadFile(filepath.Join("..", "..", "examples", "kubernetes", "exports.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(ours) != string(theirs) {
		t.Fatal("deploy/airlock-host/exports.yaml drifted from examples/kubernetes/exports.yaml")
	}
}

func TestDevSettings(t *testing.T) {
	for name, c := range map[string]struct {
		extra string
		ok    bool
	}{
		"loopback":            {sqliteStore + "listen: 127.0.0.1:8080\ndev: {autoApproveRead: true}\n", true},
		"localhost admin":     {sqliteStore + "listen: 127.0.0.1:8080\nadminListen: localhost:8081\ndev: {autoApproveRead: false}\n", true},
		"public listen":       {sqliteStore + "listen: 0.0.0.0:8080\ndev: {autoApproveRead: true}\n", false},
		"public admin listen": {sqliteStore + "listen: 127.0.0.1:8080\nadminListen: 10.0.0.1:8081\ndev: {autoApproveRead: false}\n", false},
		"shared storage":      {"storage: {mode: postgres, postgres: {dsn: '${PG_DSN}'}, redis: {address: 'redis:6379'}}\ndev: {autoApproveRead: false}\n", false},
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + c.extra, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		_, err := Load(filepath.Join(dir, "airlock.yaml"))
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
		if !c.ok && err != nil && !strings.Contains(err.Error(), "dev") {
			t.Errorf("%s: unrelated error %v", name, err)
		}
	}
}

func TestOpenAPIUpstreamSettings(t *testing.T) {
	api := func(extra, ops string) string {
		return "upstreams:\n  Api:\n    transport: openapi\n    endpoint: https://api.example/v1\n" + extra +
			"    openapi:\n      specFile: spec.yaml\n      operations: " + ops + "\n"
	}
	for name, c := range map[string]struct {
		upstreams string
		ok        bool
	}{
		"valid":            {api("", "[{id: listPets, readOnly: true}, {id: 'POST /pets', name: create_pet}]"), true},
		"no operations":    {api("", "[]"), false},
		"post read-only":   {api("", "[{id: 'POST /pets', name: p, readOnly: true}]"), false},
		"path needs name":  {api("", "[{id: 'GET /pets'}]"), false},
		"bad method":       {api("", "[{id: 'FETCH /pets', name: p}]"), false},
		"duplicate":        {api("", "[{id: a, name: x}, {id: b, name: x}]"), false},
		"plaintext secret": {strings.Replace(api("    secret: ${API_TOKEN}\n", "[{id: a}]"), "https:", "http:", 1), false},
		"missing block":    {"upstreams:\n  Api:\n    transport: openapi\n    endpoint: https://api.example\n", false},
	} {
		t.Setenv("API_TOKEN", "x")
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile, "upstreams.yaml": c.upstreams, "exports.yaml": "rules: [{upstream: Api, match: ['*'], access: read}]\n"})
		cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
			continue
		}
		if c.ok && cfg.Upstreams["Api"].OpenAPI.SpecFile != filepath.Join(dir, "spec.yaml") {
			t.Errorf("specFile not resolved: %s", cfg.Upstreams["Api"].OpenAPI.SpecFile)
		}
	}
}

func TestRegistry(t *testing.T) {
	builtin, err := LoadRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, tpl := range builtin.Templates {
		ids = append(ids, tpl.ID)
	}
	for _, want := range []string{"kubernetes", "grafana", "postgres", "mysql", "gitlab", "github", "openapi"} {
		if !slices.Contains(ids, want) {
			t.Errorf("built-in catalog lacks %s: %v", want, ids)
		}
	}
	up, rules, err := builtin.Templates[0].Snippets()
	if err != nil || !strings.Contains(up, "upstreams:\n    kubernetes:") || !strings.Contains(rules, "upstream: kubernetes") {
		t.Fatalf("snippets: %v\n%s\n%s", err, up, rules)
	}
	for name, c := range map[string]struct {
		file string
		ok   bool
		ids  int
	}{
		"override":     {"templates: [{id: grafana, title: Our Grafana, protocol: http, risk: low, upstream: {transport: http, endpoint: 'https://g.example/mcp'}}]\nupstreams: {k8s: {team: platform}}\n", true, len(ids)},
		"own only":     {"builtin: false\ntemplates: [{id: x, title: X, protocol: http, risk: low, upstream: {transport: http, endpoint: 'https://x.example/mcp'}}]\n", true, 1},
		"bad upstream": {"templates: [{id: x, title: X, protocol: http, risk: low, upstream: {transport: http, endpiont: 'https://x'}}]\n", false, 0},
		"bad rule":     {"templates: [{id: x, title: X, protocol: http, risk: low, upstream: {transport: http, endpoint: 'https://x'}, rules: [{match: [a], access: maybe}]}]\n", false, 0},
		"bad id":       {"templates: [{id: X!, title: X, protocol: http, risk: low, upstream: {transport: http, endpoint: 'https://x'}}]\n", false, 0},
		"unknown key":  {"templatez: []\n", false, 0},
		"bad risk":     {"templates: [{id: x, title: X, protocol: http, risk: extreme, upstream: {transport: http, endpoint: 'https://x'}}]\n", false, 0},
	} {
		dir := writeFiles(t, map[string]string{"registry.yaml": c.file})
		got, err := LoadRegistry(filepath.Join(dir, "registry.yaml"))
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
			continue
		}
		if c.ok && len(got.Templates) != c.ids {
			t.Errorf("%s: %d templates", name, len(got.Templates))
		}
	}
}

func TestAuthorizationServerSettings(t *testing.T) {
	as := func(fields string) string {
		return "authorizationServer:\n  issuer: https://gw.example\n  signingKey: '${AS_KEY}'\n" + fields
	}
	listen := "listen: 127.0.0.1:8080\n"
	for name, c := range map[string]struct {
		extra string
		ok    bool
	}{
		"valid":               {sqliteStore + listen + as("  redirectUris: ['https://app.example/cb', 'http://127.0.0.1/cb']\n"), true},
		"split console":       {sqliteStore + listen + "adminListen: 127.0.0.1:8081\n" + as("  consoleUrl: https://console.example\n"), true},
		"needs consoleUrl":    {sqliteStore + listen + "adminListen: 127.0.0.1:8081\n" + as(""), false},
		"memory store":        {"storage: {mode: memory}\n" + listen + as(""), false},
		"needs listen":        {sqliteStore + as(""), false},
		"issuer with path":    {sqliteStore + listen + "authorizationServer: {issuer: 'https://gw.example/as', signingKey: '${AS_KEY}'}\n", false},
		"plain http issuer":   {sqliteStore + listen + "authorizationServer: {issuer: 'http://gw.example', signingKey: '${AS_KEY}'}\n", false},
		"missing key":         {sqliteStore + listen + "authorizationServer: {issuer: 'https://gw.example'}\n", false},
		"plain http redirect": {sqliteStore + listen + as("  redirectUris: ['http://app.example/cb']\n"), false},
		"fragment redirect":   {sqliteStore + listen + as("  redirectUris: ['https://app.example/cb#x']\n"), false},
		"with oidc resource":  {sqliteStore + listen + oidcGroups + "  resource: https://gw.example/mcp\n" + as(""), false},
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + c.extra, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
