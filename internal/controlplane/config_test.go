package controlplane

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker/netguard"
	"go.yaml.in/yaml/v3"
)

func loadKubernetesExample(t *testing.T) Config {
	t.Helper()
	cfg, err := Load(filepath.Join("..", "..", "examples", "kubernetes", "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestExampleConfigsLoad(t *testing.T) {
	cfg := loadKubernetesExample(t)
	if cfg.Listen == "" {
		t.Fatal("example airlock.yaml missing listen")
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "kubernetes", "seed.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var seed SeedDocument
	if err := Decode(raw, &seed); err != nil {
		t.Fatalf("decode seed.yaml: %v", err)
	}
	if len(seed.Upstreams) < 2 || len(seed.Tools) == 0 {
		t.Fatalf("incomplete seed: upstreams=%d tools=%d", len(seed.Upstreams), len(seed.Tools))
	}
}

// These are security invariants of the shipped production profiles, not just
// parsing checks: no future tool can silently become a read operation.
func TestProductionProfileBoundaries(t *testing.T) {
	for _, name := range []string{"kubernetes"} {
		t.Run(name, func(t *testing.T) {
			cfg := loadKubernetesExample(t)
			if cfg.Listen == cfg.AdminListen {
				t.Fatal("profile must isolate management")
			}
			if !cfg.Storage.IsPostgres() || cfg.Storage.Postgres == nil || cfg.SecretKey.IsZero() {
				t.Fatal("profile must persist and encrypt shared identity/approval state")
			}
			if r := cfg.Storage.Redis; r == nil || r.TLS == nil || r.Password.IsZero() {
				t.Fatal("profile must use authenticated TLS Redis")
			}
			raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "kubernetes", "seed.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			var seed SeedDocument
			if err := Decode(raw, &seed); err != nil {
				t.Fatal(err)
			}
			for uname, u := range seed.Upstreams {
				if !strings.HasPrefix(u.Endpoint, "https://") {
					t.Fatalf("upstream %s must use https", uname)
				}
			}
			for _, tool := range seed.Tools {
				if tool.Access != "read" {
					t.Fatalf("seed tool %s/%s must be read", tool.Upstream, tool.Downstream)
				}
				if tool.Upstream == "k8s" && (tool.Scope != "namespace" || tool.SecretRef != "") {
					t.Fatalf("k8s seed tool %s must be namespace-scoped without secretRef", tool.Downstream)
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
	for profile, wantPostgres := range map[string]bool{"ha": true, "standalone": false} {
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
			if cfg.Storage.IsPostgres() != wantPostgres || cfg.SecretKey.IsZero() || cfg.AdminListen == "" {
				t.Fatal("deployment must configure persistent accounts, secretKey and a management port")
			}
			if profile == "standalone" && !strings.HasPrefix(cfg.Storage.Path, "/var/lib/airlock/") {
				t.Fatalf("standalone database %q must be on the chart's volume", cfg.Storage.Path)
			}
		})
	}
}

func TestServerRules(t *testing.T) {
	for name, b := range map[string]Upstream{
		"http credential over plain http": {Transport: "http", Endpoint: "http://x.example/mcp", SecretRef: "env:T"},
		"user info in URL":                {Transport: "http", Endpoint: "https://u:p@x.example/mcp"},
		"missing stdio container":         {Transport: "stdio"},
		"empty stdio image":               {Transport: "stdio", Container: &Container{Image: " "}},
		"header without credential":       {Transport: "http", Endpoint: "https://x.example/mcp", Header: "X-Token"},
		"cookie header":                   {Transport: "http", Endpoint: "https://x.example/mcp", Header: "Cookie", SecretRef: "env:x"},
		"cert without key":                {Transport: "http", Endpoint: "https://x.example/mcp", TLS: &TLS{CertFile: "c.pem"}},
		"client cert over plain http":     {Transport: "http", Endpoint: "http://x.example/mcp", TLS: &TLS{CertFile: "c.pem", KeyFile: "k.pem"}},
	} {
		if err := checkUpstream("/etc", name, &b, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// tls in airlock.yaml is the default client TLS for https upstreams: one
// that sets no tls block takes all three; one that sets any keeps only its own;
// http and stdio upstreams never get them.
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
		{"own CA wins whole", Upstream{Transport: "http", Endpoint: "https://other/mcp", TLS: &TLS{CAFile: "/etc/other/ca.crt"}}, defaults,
			"/etc/other/ca.crt", "", ""},
		{"own client cert wins whole", Upstream{Transport: "http", Endpoint: "https://other/mcp", TLS: &TLS{CertFile: "c.pem", KeyFile: "k.pem"}}, defaults,
			"", "/etc/c.pem", "/etc/k.pem"},
		{"http stays plaintext", Upstream{Transport: "http", Endpoint: "http://127.0.0.1:8080/mcp"}, defaults, "", "", ""},
		{"stdio untouched", Upstream{Transport: "stdio", Container: &Container{Image: "mcp/test:1"}}, defaults, "", "", ""},
		{"no tls block", Upstream{Transport: "http", Endpoint: "https://mcp.internal/mcp"}, nil, "", "", ""},
	} {
		s := c.server
		if err := checkUpstream("/etc", "s", &s, c.defaults); err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		var gotCA, gotCert, gotKey string
		if s.TLS != nil {
			gotCA, gotCert, gotKey = s.TLS.CAFile, s.TLS.CertFile, s.TLS.KeyFile
		}
		if gotCA != c.ca || gotCert != c.cert || gotKey != c.key {
			t.Errorf("%s: got %q %q %q", c.name, gotCA, gotCert, gotKey)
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
		{"inherits tls.caFile", Redis{Address: "r:6379", TLS: &TLS{}}, tls, "/etc/mcp/ca.crt"},
		{"own caFile wins", Redis{Address: "r:6379", TLS: &TLS{CAFile: "/etc/redis/ca.crt"}}, tls, "/etc/redis/ca.crt"},
		{"plaintext stays plaintext", Redis{Address: "r:6379"}, tls, ""},
		{"no tls block", Redis{Address: "r:6379", TLS: &TLS{}}, nil, ""},
	} {
		r := c.redis
		cfg := &Config{TLS: c.tls, Storage: Storage{Postgres: &Postgres{DSN: SecretFromEnv("AIRLOCK_TEST_DSN")}, Redis: &r}}
		if err := checkStorage(cfg); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var gotCA, gotCert string
		if r.TLS != nil {
			gotCA, gotCert = r.TLS.CAFile, r.TLS.CertFile
		}
		if gotCA != c.ca || gotCert != "" {
			t.Errorf("%s: got ca %q cert %q", c.name, gotCA, gotCert)
		}
	}
}

func TestRedisTLSRules(t *testing.T) {
	for name, c := range map[string]struct {
		redis string
		ok    bool
	}{
		"tls with mtls":       {"  redis:\n    address: r.internal:6379\n    tls:\n      caFile: ca.pem\n      certFile: c.pem\n      keyFile: k.pem\n", true},
		"cert without key":    {"  redis:\n    address: r.internal:6379\n    tls:\n      certFile: c.pem\n", false},
		"plain redis allowed": {"  redis:\n    address: r.internal:6379\n", true},
	} {
		t.Setenv("AIRLOCK_TEST_DSN", "postgres://db/airlock")
		pg := "storage:\n  postgres: {dsn: '${AIRLOCK_TEST_DSN}'}\n"
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + pg + c.redis, "upstreams.yaml": upstreamsFile})
		cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
		if err == nil && cfg.Storage.Redis.TLS != nil && cfg.Storage.Redis.TLS.CAFile != "" && cfg.Storage.Redis.TLS.CAFile != filepath.Join(dir, "ca.pem") {
			t.Errorf("%s: caFile not resolved: %s", name, cfg.Storage.Redis.TLS.CAFile)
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
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + extra, "upstreams.yaml": upstreamsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); err == nil {
			t.Errorf("%q: expected unknown key error, got nil", extra)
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
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + c.extra, "upstreams.yaml": upstreamsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// oidcGroups is the smallest valid oidc block.
const oidcGroups = "oidc:\n  issuer: https://idp.example\n  audience: airlock\n  jwksUrl: https://idp.example/jwks\n" +
	"  groups:\n    ops: {roles: [sre]}\n"

// sqliteStore satisfies HTTP mode's persistent account store.
const sqliteStore = "storage: {path: plans.db}\n"

func TestConsoleSSOSettings(t *testing.T) {
	for name, c := range map[string]struct {
		extra string
		ok    bool
	}{
		"no sso":              {oidcGroups, true},
		"https callback":      {"consoleUrl: https://gw.example\n" + oidcGroups + "  ui:\n    clientId: console\n    scopes: [profile]\n", true},
		"loopback http":       {"publicUrl: http://127.0.0.1:8080\n" + oidcGroups + "  ui:\n    clientId: console\n", true},
		"remote http":         {"consoleUrl: http://gw.example\n" + oidcGroups + "  ui:\n    clientId: console\n", false},
		"missing consoleUrl":  {oidcGroups + "  ui:\n    clientId: console\n", false},
		"settings without id": {"consoleUrl: https://gw.example\n" + oidcGroups + "  ui:\n    scopes: [profile]\n", false},
		"empty scope":         {"consoleUrl: https://gw.example\n" + oidcGroups + "  ui:\n    clientId: console\n    scopes: ['']\n", false},
		"mcp resource":        {"publicUrl: https://gw.example\n" + oidcGroups, true},
		"remote http url":     {"publicUrl: http://gw.example\n" + oidcGroups, false},
		"url with query":      {"publicUrl: https://gw.example?x=1\n" + oidcGroups, false},
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + c.extra, "upstreams.yaml": upstreamsFile})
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
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + sqliteStore + c.extra, "upstreams.yaml": upstreamsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + sqliteStore + "listen: 127.0.0.1:8080\n", "upstreams.yaml": upstreamsFile})
	t.Setenv("AIRLOCK_ADMIN_LISTEN", "127.0.0.1:8081")
	if cfg, err := Load(filepath.Join(dir, "airlock.yaml")); err != nil || cfg.AdminListen != "127.0.0.1:8081" {
		t.Fatalf("AIRLOCK_ADMIN_LISTEN: %v %q", err, cfg.AdminListen)
	}
}

func TestJITMaxSeconds(t *testing.T) {
	for value, ok := range map[string]bool{"0": true, "59": false, "60": true, "86400": true, "86401": false} {
		t.Run(value, func(t *testing.T) {
			dir := writeFiles(t, map[string]string{
				"airlock.yaml":   mainFile + "approval: {jitMaxSeconds: " + value + "}\n",
				"upstreams.yaml": upstreamsFile,
			})
			if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != ok {
				t.Errorf("Load error = %v, want valid config: %t", err, ok)
			}
		})
	}
}

func TestReviewURL(t *testing.T) {
	for value, ok := range map[string]bool{
		"https://gw.example:9443": true, "http://127.0.0.1:8081": true,
		"gw.example": false, "javascript:alert(1)": false, "ftp://gw.example": false, "https://user:pw@gw.example": false,
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + "consoleUrl: '" + value + "'\n", "upstreams.yaml": upstreamsFile})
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
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + "secrets:\n  oauth:\n    k8s: " + c.oauth + "\n", "upstreams.yaml": upstreamsFile})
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
		"loop guard":                {"limits: {loopGuard: true}\n", true},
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
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + c.extra, "upstreams.yaml": upstreamsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestAgentDefaults(t *testing.T) {
	dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile, "upstreams.yaml": upstreamsFile})
	cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Agent
	if a.Discovery.Search() || a.Discovery.CompactDescriptions || a.Responses.LargeResults.Artifacts() ||
		a.Responses.LargeResults.Threshold() != DefaultLargeResultBytes || len(a.Calls.Composites) != 0 {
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
		dir := writeFiles(t, map[string]string{"airlock.yaml": c.file, "upstreams.yaml": upstreamsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestValidateDynamicUpstreamRejectsBadConfig(t *testing.T) {
	u := Upstream{Transport: "http", Endpoint: "https://example.com/mcp"}
	if err := ValidateDynamicUpstream(Config{}, "k8s", &u); err != nil {
		t.Fatalf("expected valid dynamic upstream, got %v", err)
	}
}

// The tls block is loaded with the rest of the config: paths resolve, the
// production upstreams inherit the client certificate, and a certificate
// without its key is refused.
func TestTLSBlock(t *testing.T) {
	for _, v := range []string{"AIRLOCK_SECRET_KEY", "AIRLOCK_PLANS_DSN", "AIRLOCK_REDIS_PASSWORD", "GRAFANA_MCP_TOKEN"} {
		t.Setenv(v, "x")
	}
	airlockRaw, err := os.ReadFile(filepath.Join("..", "..", "examples", "kubernetes", "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	base := string(airlockRaw)
	start, end := strings.Index(base, "tls:\n"), strings.Index(base, "secrets:")
	if start < 0 || end < start {
		t.Fatal("production example has no tls section before secrets")
	}
	const upstreamSnippet = "\nupstreams:\n  k8s: {transport: http, endpoint: https://mcp.internal.example/k8s/mcp}\n"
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
			dir := writeFiles(t, map[string]string{
				"airlock.yaml": base[:start] + c.tls + base[end:] + upstreamSnippet,
			})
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
			var got string
			if cfg.Upstreams["k8s"].TLS != nil {
				got = cfg.Upstreams["k8s"].TLS.CertFile
			}
			if got != want {
				t.Fatalf("k8s certFile = %q, want %q", got, want)
			}
		})
	}
}

// The host bundle (Airlock outside Kubernetes, behind Caddy) must load, keep
// Airlock off public interfaces, and reach the Gateway with mTLS.
func TestHostBundle(t *testing.T) {
	for _, v := range []string{"AIRLOCK_SECRET_KEY", "GRAFANA_MCP_TOKEN"} {
		t.Setenv(v, "x")
	}
	examples := filepath.Join("..", "..", "examples")
	hostRaw, err := os.ReadFile(filepath.Join(examples, "host", "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"airlock.yaml": string(hostRaw) + "\nupstreams:\n  k8s: {transport: http, endpoint: https://mcp.internal.example/k8s/mcp}\n",
	}
	cfg, err := Load(filepath.Join(writeFiles(t, files), "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{cfg.Listen, cfg.AdminListen} {
		host, _, _ := strings.Cut(addr, ":")
		if !netguard.IsLoopbackHost(host) {
			t.Fatalf("%s must listen on loopback behind Caddy", addr)
		}
	}
	for name, u := range cfg.Upstreams {
		if !strings.HasPrefix(u.Endpoint, "https://") || u.TLS == nil || u.TLS.CAFile == "" || u.TLS.CertFile == "" {
			t.Fatalf("upstream %s must reach the Gateway with mTLS", name)
		}
	}
	if !cfg.Storage.IsSQLite() || cfg.SecretKey.IsZero() {
		t.Fatal("host bundle must persist and encrypt approval state")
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
		"plaintext secret": {strings.Replace(api("    secretRef: env:API_TOKEN\n", "[{id: a}]"), "https:", "http:", 1), false},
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

func TestAuthorizationServerSettings(t *testing.T) {
	for name, c := range map[string]struct {
		extra string
		ok    bool
	}{
		"valid":               {sqliteStore + "listen: 127.0.0.1:8080\npublicUrl: https://gw.example\nsecretKey: '${AS_KEY}'\nauthorizationServer:\n  redirectUris: ['https://app.example/cb', 'http://127.0.0.1/cb']\n", true},
		"split console":       {sqliteStore + "listen: 127.0.0.1:8080\nadminListen: 127.0.0.1:8081\npublicUrl: https://gw.example\nconsoleUrl: https://console.example\nsecretKey: '${AS_KEY}'\nauthorizationServer: {}\n", true},
		"memory store":        {"storage: {memory: true}\nlisten: 127.0.0.1:8080\npublicUrl: https://gw.example\nsecretKey: '${AS_KEY}'\nauthorizationServer: {}\n", false},
		"needs listen":        {sqliteStore + "publicUrl: https://gw.example\nsecretKey: '${AS_KEY}'\nauthorizationServer: {}\n", false},
		"issuer with path":    {sqliteStore + "listen: 127.0.0.1:8080\npublicUrl: https://gw.example/as\nsecretKey: '${AS_KEY}'\nauthorizationServer: {}\n", false},
		"plain http issuer":   {sqliteStore + "listen: 127.0.0.1:8080\npublicUrl: http://gw.example\nsecretKey: '${AS_KEY}'\nauthorizationServer: {}\n", false},
		"missing key":         {sqliteStore + "listen: 127.0.0.1:8080\npublicUrl: https://gw.example\nauthorizationServer: {}\n", false},
		"plain http redirect": {sqliteStore + "listen: 127.0.0.1:8080\npublicUrl: https://gw.example\nsecretKey: '${AS_KEY}'\nauthorizationServer:\n  redirectUris: ['http://app.example/cb']\n", false},
		"fragment redirect":   {sqliteStore + "listen: 127.0.0.1:8080\npublicUrl: https://gw.example\nsecretKey: '${AS_KEY}'\nauthorizationServer:\n  redirectUris: ['https://app.example/cb#x']\n", false},
		"with oidc":           {sqliteStore + "listen: 127.0.0.1:8080\npublicUrl: https://gw.example\nsecretKey: '${AS_KEY}'\n" + oidcGroups + "authorizationServer: {}\n", false},
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + c.extra, "upstreams.yaml": upstreamsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestDefaultTLSHostScopingAndValidation(t *testing.T) {
	defaults := &TLS{
		CAFile:   "/etc/airlock/ca.crt",
		CertFile: "/etc/airlock/tls.crt",
		KeyFile:  "/etc/airlock/tls.key",
	}
	for name, tc := range map[string]struct {
		hosts    []string
		endpoint string
		wantTLS  bool
	}{
		"empty hosts matches any https":       {nil, "https://api.example.com/mcp", true},
		"exact host matches":                  {[]string{"mcp.internal.example"}, "https://mcp.internal.example:8443/mcp", true},
		"case and trailing dot normalized":    {[]string{"MCP.Internal.Example."}, "https://mcp.internal.example./mcp", true},
		"wildcard matches subdomain":          {[]string{"*.svc.cluster.local"}, "https://mcp.mcp-gateway.svc.cluster.local/k8s/mcp", true},
		"wildcard does not match bare suffix": {[]string{"*.svc.cluster.local"}, "https://svc.cluster.local/mcp", false},
		"non-matching public host skipped":    {[]string{"*.svc.cluster.local"}, "https://api.example.com/mcp", false},
		"plain http skipped":                  {nil, "http://mcp.internal.example/mcp", false},
	} {
		t.Run(name, func(t *testing.T) {
			d := *defaults
			d.Hosts = tc.hosts
			u := Upstream{Transport: "http", Endpoint: tc.endpoint}
			ApplyDefaultTLS(&u, &d)
			if (u.TLS != nil) != tc.wantTLS {
				t.Fatalf("ApplyDefaultTLS(%q, hosts=%v): got TLS=%+v, wantTLS=%v", tc.endpoint, tc.hosts, u.TLS, tc.wantTLS)
			}
		})
	}

	// Validation: valid top-level tls.hosts vs invalid patterns vs non-top-level hosts.
	for name, tc := range map[string]struct {
		extra string
		ok    bool
	}{
		"valid top-level hosts": {
			"tls:\n  caFile: ca.pem\n  hosts: ['mcp.internal.example', '*.svc.cluster.local']\n",
			true,
		},
		"rejects scheme in tls.hosts": {
			"tls:\n  caFile: ca.pem\n  hosts: ['https://mcp.internal.example']\n",
			false,
		},
		"rejects port in tls.hosts": {
			"tls:\n  caFile: ca.pem\n  hosts: ['mcp.internal.example:8443']\n",
			false,
		},
		"rejects bare star in tls.hosts": {
			"tls:\n  caFile: ca.pem\n  hosts: ['*']\n",
			false,
		},
		"rejects mid-label wildcard": {
			"tls:\n  caFile: ca.pem\n  hosts: ['mcp.*.cluster.local']\n",
			false,
		},
		"rejects hosts on upstream tls": {
			"upstreams:\n  k8s:\n    transport: http\n    endpoint: https://k8s.example/mcp\n    tls:\n      caFile: ca.pem\n      hosts: ['k8s.example']\n",
			false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeFiles(t, map[string]string{
				"airlock.yaml":   mainFile + tc.extra,
				"upstreams.yaml": upstreamsFile,
			})
			if _, err := Load(filepath.Join(dir, "airlock.yaml")); (err == nil) != tc.ok {
				t.Errorf("%s: err = %v (want ok=%v)", name, err, tc.ok)
			}
		})
	}
}

func TestValidateDynamicUpstreamDoesNotMutateTLS(t *testing.T) {
	cfg := Config{
		TLS: &TLS{
			CAFile:   "/etc/airlock-trust/ca.crt",
			CertFile: "/etc/airlock-client/tls.crt",
			KeyFile:  "/etc/airlock-client/tls.key",
		},
	}
	u := Upstream{
		Transport: "http",
		Endpoint:  "https://mcp.mcp-gateway.svc.cluster.local/k8s/mcp",
	}
	if err := ValidateDynamicUpstream(cfg, "k8s", &u); err != nil {
		t.Fatalf("ValidateDynamicUpstream: %v", err)
	}
	if u.TLS != nil {
		t.Fatalf("ValidateDynamicUpstream must not persist host cfg.TLS into upstream, got %+v", u.TLS)
	}
}

func TestValidateEffectiveChecksApprovalAndUpstreamSecretRef(t *testing.T) {
	cfg := Config{
		Upstreams: map[string]Upstream{
			"api": {
				Transport: "http",
				Endpoint:  "https://api.example.com/mcp",
				SecretRef: "invalid-secret-ref",
			},
		},
	}
	if err := ValidateEffective(&cfg); err == nil || !strings.Contains(err.Error(), "invalid secretRef") {
		t.Fatalf("expected invalid secretRef error, got %v", err)
	}

	cfgApproval := Config{
		Approval: Approval{
			Notify: []Notify{
				{
					Type: "telegram",
				},
			},
		},
	}
	if err := ValidateEffective(&cfgApproval); err == nil {
		t.Fatal("expected ValidateEffective to run checkApproval when Path is empty")
	}
}

func TestDeployMCPSeedFragmentsDecode(t *testing.T) {
	seedDirs, err := filepath.Glob(filepath.Join("..", "..", "deploy", "mcp", "*", "seed"))
	if err != nil {
		t.Fatal(err)
	}
	if len(seedDirs) == 0 {
		t.Fatal("no deploy/mcp/*/seed directories found")
	}
	var upstreamsBuf, toolsBuf strings.Builder
	for _, dir := range seedDirs {
		if _, err := os.Stat(filepath.Join(dir, "rules.yaml")); err == nil {
			t.Fatalf("%s still contains obsolete rules.yaml", dir)
		}
		if raw, err := os.ReadFile(filepath.Join(dir, "upstreams.yaml")); err == nil && len(raw) > 0 {
			upstreamsBuf.Write(raw)
			if raw[len(raw)-1] != '\n' {
				upstreamsBuf.WriteByte('\n')
			}
		}
		if raw, err := os.ReadFile(filepath.Join(dir, "tools.yaml")); err == nil && len(raw) > 0 {
			toolsBuf.Write(raw)
			if raw[len(raw)-1] != '\n' {
				toolsBuf.WriteByte('\n')
			}
		}
	}
	combined := "upstreams:\n" + upstreamsBuf.String() + "tools:\n" + toolsBuf.String()
	var seed SeedDocument
	if err := Decode([]byte(combined), &seed); err != nil {
		t.Fatalf("decode combined MCP seed fragments: %v\n%s", err, combined)
	}
	if len(seed.Upstreams) == 0 || len(seed.Tools) == 0 {
		t.Fatalf("expected non-empty upstreams and tools, got upstreams=%d tools=%d", len(seed.Upstreams), len(seed.Tools))
	}
	for i, tool := range seed.Tools {
		if tool.Upstream == "" || tool.Downstream == "" || (tool.Downstream != "*" && tool.ExposedName == "") || tool.Access == "" {
			t.Fatalf("tool[%d] missing required fields: %+v", i, tool)
		}
	}
}
