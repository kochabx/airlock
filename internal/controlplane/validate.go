package controlplane

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
)

// checkConfig runs the cross-field rules struct tags cannot express. Each
// step covers one section; the first failure is returned.
func checkConfig(cfg *Config) error {
	for _, step := range []func(*Config) error{
		checkAudit, checkPlugins, checkUpstreams, checkRules, checkAccounts,
		checkListeners, checkStdio, checkOIDC, checkAgent, checkApproval, checkSecrets, checkStorage, checkDev, checkAuthorizationServer,
		checkA2A, checkLLM,
	} {
		if err := step(cfg); err != nil {
			return err
		}
	}
	return nil
}

func checkAudit(cfg *Config) error {
	if cfg.Audit.File == "" && !cfg.Audit.Stderr && cfg.Audit.ClickHouse == nil && cfg.Audit.Syslog == "" {
		return fmt.Errorf("configure an audit sink")
	}
	if cfg.Audit.ForensicsFile != "" && cfg.Audit.ForensicsPublicKeyFile == "" {
		return fmt.Errorf("forensicsFile requires forensicsPublicKeyFile")
	}
	// UDP drops messages without telling anyone: it cannot back a
	// fail-closed audit trail.
	if strings.HasPrefix(cfg.Audit.Syslog, "udp://") && cfg.Audit.Failure != "warn" {
		return fmt.Errorf("audit.syslog over udp cannot guarantee delivery; use tcp:// or set audit.failure: warn")
	}
	if c := cfg.Audit.ClickHouse; c != nil {
		if u, err := url.Parse(c.URL); err != nil || !secureURL(u) {
			return fmt.Errorf("audit.clickhouse.url must be https (http only for localhost)")
		}
		if !clickHouseTable.MatchString(c.Table) {
			return fmt.Errorf("audit.clickhouse.table %q is not a plain [database.]table name", c.Table)
		}
	}
	return nil
}

var clickHouseTable = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}(\.[A-Za-z_][A-Za-z0-9_]{0,63})?$`)

func checkPlugins(cfg *Config) error {
	if cfg.Plugins.RequireSignature && cfg.Plugins.PublicKeyFile == "" {
		return errors.New("plugins.requireSignature needs plugins.publicKeyFile")
	}
	return nil
}

// checkUpstreams validates every upstream and resolves its file paths.
func checkUpstreams(cfg *Config) error {
	base := filepath.Dir(cfg.Path)
	for _, name := range slices.Sorted(maps.Keys(cfg.Upstreams)) {
		source := cfg.Upstreams[name]
		if err := checkUpstream(base, name, &source, cfg.TLS); err != nil {
			return err
		}
		cfg.Upstreams[name] = source
	}
	return nil
}

func checkRules(cfg *Config) error {
	for i, rule := range cfg.Rules {
		for _, server := range rule.Upstreams() {
			if _, ok := cfg.Upstreams[server]; !ok {
				return fmt.Errorf("rule %d references unknown upstream %q", i+1, server)
			}
		}
		if err := rule.checkRoute(); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
		// A malformed glob would silently match nothing.
		for _, pattern := range slices.Concat(rule.Match, rule.Exclude) {
			if _, err := path.Match(pattern, ""); err != nil {
				return fmt.Errorf("rule %d: invalid pattern %q: %w", i+1, pattern, err)
			}
		}
	}
	return nil
}

// checkAccounts: over HTTP every caller is a user in the account store,
// which lives in the approval database and must survive restarts.
func checkAccounts(cfg *Config) error {
	if cfg.Listen != "" && !cfg.Storage.Durable() {
		return errors.New(
			"HTTP mode keeps users and API tokens in the database: set storage.mode to sqlite or postgres",
		)
	}
	return nil
}

// checkDev keeps development conveniences on one developer's machine: no
// shared storage, and every listener bound to loopback.
func checkDev(cfg *Config) error {
	if cfg.Dev == nil {
		return nil
	}
	if cfg.Storage.Mode == StoragePostgres {
		return fmt.Errorf("dev is for one local gateway; it cannot be used with postgres storage")
	}
	for _, addr := range []string{cfg.Listen, cfg.AdminListen} {
		if addr == "" {
			continue
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil || !Loopback(host) {
			return fmt.Errorf("dev needs listen addresses on loopback, got %q", addr)
		}
	}
	return nil
}

func checkListeners(cfg *Config) error {
	if cfg.Metrics != nil && cfg.Listen != "" && SameSocket(cfg.Metrics.Listen, cfg.Listen) {
		return fmt.Errorf("metrics.listen %q must differ from listen %q", cfg.Metrics.Listen, cfg.Listen)
	}
	if cfg.AdminListen == "" {
		return nil
	}
	if cfg.Listen == "" {
		return fmt.Errorf("adminListen needs listen (HTTP mode)")
	}
	if SameSocket(cfg.AdminListen, cfg.Listen) {
		return fmt.Errorf("adminListen %q must differ from listen %q", cfg.AdminListen, cfg.Listen)
	}
	if cfg.Metrics != nil && SameSocket(cfg.AdminListen, cfg.Metrics.Listen) {
		return fmt.Errorf("adminListen %q must differ from metrics.listen %q", cfg.AdminListen, cfg.Metrics.Listen)
	}
	return nil
}

func checkOIDC(cfg *Config) error {
	o := cfg.OIDC
	if o == nil {
		return nil
	}
	if o.Resource != "" {
		u, err := url.Parse(o.Resource)
		if err != nil || !secureURL(u) || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf(
				"oidc.resource must be the https URL of /mcp without query or fragment (http only for localhost)",
			)
		}
	}
	if o.UI != nil {
		u, err := url.Parse(o.UI.RedirectURL)
		if err != nil || !secureURL(u) || u.Path != "/ui/auth/callback" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf(
				"oidc.ui.redirectUrl must be https://<gateway>/ui/auth/callback (http only for localhost)",
			)
		}
	}
	return nil
}

func checkStdio(cfg *Config) error {
	if cfg.Listen == "" && (cfg.Stdio.Principal == "" || cfg.Stdio.Agent == "") {
		return errors.New("stdio mode (no listen) needs stdio.principal and stdio.agent")
	}
	return nil
}

func checkAgent(cfg *Config) error {
	d := cfg.Agent.Discovery
	if !d.Search() && (len(d.AlwaysList) > 0 || d.MaxResults > 0) {
		return errors.New("agent.discovery: alwaysList and maxResults need mode: search")
	}
	for _, glob := range d.AlwaysList {
		if _, err := filepath.Match(glob, ""); err != nil {
			return fmt.Errorf("agent.discovery.alwaysList: bad pattern %q", glob)
		}
	}
	if l := cfg.Agent.Responses.LargeResults; !l.Artifacts() && l.ThresholdBytes > 0 {
		return errors.New("agent.responses.largeResults: thresholdBytes needs mode: artifact")
	}
	return nil
}

func checkApproval(cfg *Config) error {
	a := cfg.Approval
	if r := a.ReviewURL; r != "" {
		if u, err := url.Parse(r); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
			u.User != nil {
			return fmt.Errorf("approval.reviewUrl must be an http(s) URL such as https://airlock.example/ui/")
		}
	}
	if a.RequireEncryption && a.EncryptionKey.IsZero() {
		return fmt.Errorf("approval.requireEncryption needs approval.encryptionKey")
	}
	if l := a.Lark; l != nil {
		if l.AppID.IsZero() || l.AppSecret.IsZero() {
			return fmt.Errorf("approval.lark needs appId and appSecret")
		}
		named := l.Domain == "" || l.Domain == "feishu" || l.Domain == "lark"
		if u, err := url.Parse(l.Domain); !named && (err != nil || u.Scheme != "https" || u.Host == "") {
			return fmt.Errorf("approval.lark.domain must be feishu, lark or an https URL")
		}
	}
	for i, n := range a.Notify {
		if n.URL.IsZero() {
			return fmt.Errorf("approval.notify[%d]: url is required", i)
		}
		if !n.Secret.IsZero() && (n.Type == "slack" || n.Type == "wecom") {
			return fmt.Errorf("approval.notify[%d]: %s webhooks have no request signing; remove secret", i, n.Type)
		}
	}
	return nil
}

func checkSecrets(cfg *Config) error {
	if v := cfg.Secrets.Vault; v != nil {
		if v.Token.IsZero() {
			return fmt.Errorf("secrets.vault.token is required")
		}
		if u, err := url.Parse(v.Address); err != nil || !secureURL(u) || u.Host == "" {
			return fmt.Errorf("secrets.vault.address must be https (http only for localhost)")
		}
	}
	// Tool credentials may not read the gateway's own secrets.
	reserved := cfg.SecretEnvNames()
	for _, alias := range slices.Sorted(maps.Keys(cfg.Secrets.Env)) {
		name := cfg.Secrets.Env[alias]
		if name == "" || slices.Contains(reserved, name) || ReservedEnv(name) {
			return fmt.Errorf("secrets.env.%s: %q is reserved for the gateway's own credentials", alias, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Secrets.OAuth)) {
		o := cfg.Secrets.OAuth[name]
		if u, err := url.Parse(o.TokenURL); err != nil || !secureURL(u) {
			return fmt.Errorf("secrets.oauth.%s.tokenUrl must be https (http only for localhost)", name)
		}
		if o.ClientID == "" && o.SubjectTokenFile == "" {
			return fmt.Errorf(
				"secrets.oauth.%s needs clientId (client credentials) or subjectTokenFile (token exchange)",
				name,
			)
		}
		if !o.ClientSecret.IsZero() && o.ClientID == "" {
			return fmt.Errorf("secrets.oauth.%s.clientSecret needs clientId", name)
		}
	}
	return nil
}

// checkStorage: shared needs both PostgreSQL and Redis, and the other
// modes take neither, so a replicated setup can never half-share state.
func checkStorage(cfg *Config) error {
	s := cfg.Storage
	shared := s.Mode == StoragePostgres
	switch {
	case shared && (s.Postgres == nil || s.Postgres.DSN.IsZero()):
		return errors.New("storage.mode postgres needs storage.postgres.dsn")
	case shared && s.Redis == nil:
		return errors.New("storage.mode postgres needs storage.redis")
	case !shared && (s.Postgres != nil || s.Redis != nil):
		return fmt.Errorf("storage.postgres and storage.redis need storage.mode: postgres (mode is %q)", s.Mode)
	case shared && s.Path != "":
		return errors.New("storage.path is the local SQLite file; remove it with storage.mode: postgres")
	}
	r := s.Redis
	if r == nil {
		return nil
	}
	if (r.CertFile == "") != (r.KeyFile == "") {
		return fmt.Errorf("storage.redis certFile and keyFile must be set together")
	}
	if !r.TLS && r.CAFile+r.CertFile != "" {
		return fmt.Errorf("storage.redis caFile and certFile require tls: true")
	}
	// Only the CA is shared: the tls client certificate is Airlock's identity
	// towards MCP servers, not towards Redis.
	if r.TLS && r.CAFile == "" && cfg.TLS != nil {
		r.CAFile = cfg.TLS.CAFile
	}
	return nil
}

// checkAuthorizationServer keeps the built-in OAuth server's URLs plain
// origins and away from configurations it cannot serve.
func checkAuthorizationServer(cfg *Config) error {
	a := cfg.AuthorizationServer
	if a == nil {
		return nil
	}
	for name, raw := range map[string]string{"issuer": a.Issuer, "consoleUrl": a.ConsoleURL} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || !secureURL(u) || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
			return fmt.Errorf("authorizationServer.%s must be an https origin (or http on loopback) without a path", name)
		}
	}
	switch {
	case a.SigningKey.IsZero():
		return errors.New("authorizationServer.signingKey is required (32 bytes, base64 or hex)")
	case cfg.Listen == "":
		return errors.New("authorizationServer needs HTTP mode (listen)")
	case cfg.Storage.Mode == StorageMemory:
		return errors.New("authorizationServer keeps clients and tokens in the database: use storage.mode sqlite or postgres")
	case cfg.OIDC != nil && cfg.OIDC.Resource != "":
		return errors.New("oidc.resource and authorizationServer both publish /mcp's authorization server: keep one")
	case cfg.AdminListen != "" && a.ConsoleURL == "":
		return errors.New("authorizationServer.consoleUrl is required with adminListen: consent happens in the console")
	}
	for _, r := range a.RedirectURIs {
		u, err := url.Parse(r)
		insecure := u != nil && (u.Scheme == "http" && !Loopback(u.Hostname()) || u.Scheme == "javascript" || u.Scheme == "data")
		if err != nil || u.Scheme == "" || u.Fragment != "" || insecure {
			return fmt.Errorf("authorizationServer.redirectUris: %q is not an allowed redirect URI", r)
		}
	}
	return nil
}

// checkOpenAPI resolves the document path and checks what can be checked
// without reading it; the connector checks the rest against the document.
func checkOpenAPI(base, name string, o *OpenAPI) error {
	if o == nil {
		return nil
	}
	o.SpecFile = relative(base, o.SpecFile)
	names := map[string]bool{}
	for _, op := range o.Operations {
		if method, path, ok := strings.Cut(op.ID, " "); ok {
			methods := []string{"GET", "PUT", "POST", "DELETE", "PATCH", "HEAD", "OPTIONS"}
			if !slices.Contains(methods, method) || !strings.HasPrefix(path, "/") {
				return fmt.Errorf("upstream %q: operation %q must be an operationId or \"METHOD /path\"", name, op.ID)
			}
			if op.ReadOnly && method != "GET" && method != "HEAD" {
				return fmt.Errorf("upstream %q: operation %q: only GET and HEAD can be readOnly", name, op.ID)
			}
			if op.Name == "" {
				return fmt.Errorf("upstream %q: operation %q needs a name", name, op.ID)
			}
		}
		key := op.Name
		if key == "" {
			key = op.ID
		}
		if names[key] {
			return fmt.Errorf("upstream %q: tool %q is declared twice", name, key)
		}
		names[key] = true
	}
	return nil
}

// ReservedEnv reports gateway variables a tool secret may never read.
func ReservedEnv(name string) bool {
	return strings.HasPrefix(name, "AIRLOCK_") && !strings.HasPrefix(name, "AIRLOCK_TOOL_")
}

// secureURL reports whether u is https, or http to this machine.
func secureURL(u *url.URL) bool {
	return u.Scheme == "https" || u.Scheme == "http" && Loopback(u.Hostname())
}

// checkUpstream validates transport-specific endpoint rules, gives an https
// upstream that sets no TLS files of its own the shared tls defaults, and
// resolves paths.
func checkUpstream(base, name string, source *Upstream, defaults *TLS) error {
	if source.Transport == broker.TransportStdio {
		if !source.Secret.IsZero() {
			return fmt.Errorf(
				"upstream %q: secret is for http upstreams; stdio servers get credentials through passEnv",
				name,
			)
		}
		if !filepath.IsAbs(source.Command) {
			return fmt.Errorf("upstream %q command must be absolute", name)
		}
		return nil
	}
	if err := checkOpenAPI(base, name, source.OpenAPI); err != nil {
		return err
	}
	if (source.CertFile == "") != (source.KeyFile == "") {
		return fmt.Errorf("upstream %q certFile and keyFile must be set together", name)
	}
	for _, field := range []*string{&source.CAFile, &source.CertFile, &source.KeyFile} {
		if *field != "" {
			*field = relative(base, *field)
		}
	}
	endpoint, err := url.Parse(source.Endpoint)
	if err != nil || endpoint.User != nil || endpoint.Fragment != "" {
		return fmt.Errorf("invalid endpoint for upstream %q", name)
	}
	credential := !source.Secret.IsZero() || source.SecretRef != ""
	plainAllowed := endpoint.Scheme == "http" && !credential && source.CAFile == "" && source.CertFile == ""
	if endpoint.Hostname() == "" || (endpoint.Scheme != "https" && !plainAllowed) {
		return fmt.Errorf("invalid endpoint for upstream %q", name)
	}
	// The shared defaults apply as a whole, so an upstream's own CA is never
	// combined with another server's client certificate.
	if defaults != nil && endpoint.Scheme == "https" && source.CAFile+source.CertFile+source.KeyFile == "" {
		source.CAFile, source.CertFile, source.KeyFile = defaults.CAFile, defaults.CertFile, defaults.KeyFile
	}
	reserved := source.Header == "Host" || source.Header == "Cookie"
	if source.Header != "" && (!credential || http.CanonicalHeaderKey(source.Header) != source.Header || reserved) {
		return fmt.Errorf("invalid auth header for upstream %q", name)
	}
	return nil
}

// SameSocket reports whether two host:port addresses would collide: the
// same port on the same host, or on any host when either is a wildcard.
func SameSocket(a, b string) bool {
	ha, pa, errA := net.SplitHostPort(a)
	hb, pb, errB := net.SplitHostPort(b)
	if errA != nil || errB != nil || pa != pb {
		return false
	}
	wildcard := func(h string) bool { ip := net.ParseIP(h); return h == "" || ip != nil && ip.IsUnspecified() }
	return wildcard(ha) || wildcard(hb) || strings.EqualFold(ha, hb) || Loopback(ha) && Loopback(hb)
}

// Loopback reports whether host is this machine (localhost or a loopback IP).
func Loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func checkTLSPaths(base, label string, t *TLS) error {
	if t == nil {
		return nil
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

func checkA2A(cfg *Config) error {
	if cfg.A2A == nil || !cfg.A2A.Enabled {
		return nil
	}
	base := filepath.Dir(cfg.Path)
	for _, name := range slices.Sorted(maps.Keys(cfg.A2A.Agents)) {
		agent := cfg.A2A.Agents[name]
		u, err := url.Parse(agent.Endpoint)
		if err != nil || !secureURL(u) {
			return fmt.Errorf("a2a.agents.%s.endpoint must be https (http only for localhost)", name)
		}
		if err := checkTLSPaths(base, "a2a.agents."+name+".tls", agent.TLS); err != nil {
			return err
		}
	}
	return nil
}

func checkLLM(cfg *Config) error {
	if cfg.LLM == nil || !cfg.LLM.Enabled {
		return nil
	}
	base := filepath.Dir(cfg.Path)
	for _, name := range slices.Sorted(maps.Keys(cfg.LLM.Providers)) {
		prov := cfg.LLM.Providers[name]
		u, err := url.Parse(prov.BaseURL)
		if err != nil || !secureURL(u) {
			return fmt.Errorf("llm.providers.%s.baseUrl must be https (http only for localhost)", name)
		}
		if err := checkTLSPaths(base, "llm.providers."+name+".tls", prov.TLS); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.LLM.Routes)) {
		route := cfg.LLM.Routes[name]
		for i, target := range route.Targets {
			if _, ok := cfg.LLM.Providers[target.Provider]; !ok {
				return fmt.Errorf("llm.routes.%s.targets[%d] references unknown provider %q", name, i, target.Provider)
			}
		}
	}
	return nil
}
