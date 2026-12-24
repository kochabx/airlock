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

	"github.com/go-playground/validator/v10"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/netguard"
)

// ValidateEffective checks the configuration after dynamic overlays have been applied.
func ValidateEffective(cfg *Config) error {
	if cfg.Path != "" {
		return checkConfig(cfg)
	}
	// Programmatic gateways supply their listener, audit and policy clients
	// directly. Validate the sections a database overlay can change.
	for _, step := range []func(*Config) error{
		checkUpstreams, checkRules, checkRoles, checkAgent, checkA2A, checkLLM, checkEgress,
	} {
		if err := step(cfg); err != nil {
			return err
		}
	}
	return nil
}

// checkConfig runs the cross-field rules struct tags cannot express. Each
// step covers one section; the first failure is returned.
func checkConfig(cfg *Config) error {
	for _, step := range []func(*Config) error{
		checkAudit, checkPlugins, checkRuntime, checkDefaultTLS, checkUpstreams, checkRules, checkAccounts,
		checkListeners, checkStdio, checkRoles, checkOIDC, checkAgent, checkApproval, checkSecrets, checkStorage, checkAuthorizationServer,
		checkA2A, checkLLM, checkEgress, checkPolicy,
	} {
		if err := step(cfg); err != nil {
			return err
		}
	}
	return nil
}

func checkPolicy(cfg *Config) error {
	if cfg.Policy.BundleURL == "" {
		return nil
	}
	u, err := url.Parse(cfg.Policy.BundleURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("policy.bundleUrl must be an https URL")
	}
	if cfg.Policy.PublicKeyFile == "" {
		return errors.New("policy.bundleUrl requires policy.publicKeyFile")
	}
	return nil
}

func checkEgress(cfg *Config) error {
	engine, err := cfg.Egress.Compile()
	if err != nil {
		return err
	}
	if cfg.LLM != nil && !engine.HasProfile(cfg.LLM.DefaultRedactProfile) {
		return fmt.Errorf("unknown LLM egress profile")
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
		if u, err := url.Parse(c.URL); err != nil || !netguard.IsSecureURL(u) {
			return fmt.Errorf("audit.clickhouse.url must be https (http only for localhost)")
		}
		if !clickHouseTable.MatchString(c.Table) {
			return fmt.Errorf("audit.clickhouse.table %q is not a plain [database.]table name", c.Table)
		}
	}
	return nil
}

var clickHouseTable = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}(\.[A-Za-z_][A-Za-z0-9_]{0,63})?$`)

func checkRuntime(cfg *Config) error {
	if cfg.Runtime == nil {
		return nil
	}
	u, err := url.Parse(cfg.Runtime.Endpoint)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("runtime.endpoint must be an http or https URL")
	}
	return checkTLSPaths(filepath.Dir(cfg.Path), "runtime.tls", cfg.Runtime.TLS)
}

func checkPlugins(cfg *Config) error {
	if cfg.Plugins.RequireSignature && cfg.Plugins.PublicKeyFile == "" {
		return errors.New("plugins.requireSignature needs plugins.publicKeyFile")
	}
	return nil
}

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

func checkScope(label, scope string) error {
	if !broker.ValidToolScope(scope) {
		return fmt.Errorf("%s: invalid scope %q", label, scope)
	}
	return nil
}

func checkRules(cfg *Config) error {
	for _, tool := range cfg.Tools {
		if err := checkScope(fmt.Sprintf("tool %q", tool.Name), tool.Scope); err != nil {
			return err
		}
	}
	for i, rule := range cfg.Rules {
		if err := checkScope(fmt.Sprintf("rule %d", i+1), rule.Scope); err != nil {
			return err
		}
		for _, server := range rule.Upstreams() {
			if _, ok := cfg.Upstreams[server]; !ok {
				return fmt.Errorf("rule %d references unknown upstream %q", i+1, server)
			}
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
			"HTTP mode keeps users and API tokens in the database: set storage.path or storage.postgres",
		)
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
	if r := cfg.OIDCResource(); r != "" {
		u, err := url.Parse(r)
		if err != nil || !netguard.IsSecureURL(u) || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf(
				"publicUrl must be an https origin without query or fragment (http only for localhost)",
			)
		}
	}
	if o.UI != nil {
		redir := cfg.OIDCRedirectURL()
		if redir == "" {
			return fmt.Errorf("oidc.ui requires consoleUrl or publicUrl")
		}
		u, err := url.Parse(redir)
		if err != nil || !netguard.IsSecureURL(u) || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf(
				"consoleUrl/publicUrl must be an https origin (http only for localhost)",
			)
		}
	}
	for name, g := range o.Groups {
		for key := range g.Scopes {
			if !broker.ValidScopeKey(key) {
				return fmt.Errorf("oidc.groups.%s.scopes: invalid scope key %q", name, key)
			}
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
	if r := cfg.ReviewURL(); r != "" {
		if u, err := url.Parse(r); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
			u.User != nil {
			return fmt.Errorf("consoleUrl/publicUrl must be an http(s) URL such as https://airlock.example")
		}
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
		if n.Type == "telegram" {
			if n.Secret.IsZero() {
				return fmt.Errorf("approval.notify[%d]: bot token secret is required for telegram", i)
			}
			if strings.TrimSpace(n.ChatID) == "" {
				return fmt.Errorf("approval.notify[%d]: chatId is required for telegram", i)
			}
			continue
		}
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
		if u, err := url.Parse(v.Address); err != nil || !netguard.IsSecureURL(u) || u.Host == "" {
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
		if u, err := url.Parse(o.TokenURL); err != nil || !netguard.IsSecureURL(u) {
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
	if cfg.IAMSignPublicKey != "" {
		if _, err := iam.ParseEd25519PublicKey(cfg.IAMSignPublicKey); err != nil {
			return err
		}
	}
	return nil
}

// checkStorage: postgres needs Redis, and non-postgres modes take neither,
// so a replicated setup can never half-share state.
func checkStorage(cfg *Config) error {
	s := cfg.Storage
	shared := s.IsPostgres()
	switch {
	case s.Memory && (s.Postgres != nil || s.Redis != nil || s.Path != ""):
		return errors.New("storage.memory cannot be combined with postgres, redis or path")
	case shared && s.Postgres.DSN.IsZero():
		return errors.New("storage.postgres.dsn is required")
	case shared && s.Redis == nil:
		return errors.New("storage.postgres requires storage.redis")
	case !shared && s.Redis != nil:
		return errors.New("storage.redis requires storage.postgres")
	case shared && s.Path != "":
		return errors.New("storage.path is for sqlite; remove it when using storage.postgres")
	}
	r := s.Redis
	if r == nil || r.TLS == nil {
		return nil
	}
	if err := checkTLSPaths(filepath.Dir(cfg.Path), "storage.redis.tls", r.TLS); err != nil {
		return err
	}
	// Only the CA is shared: the tls client certificate is Airlock's identity
	// towards MCP servers, not towards Redis.
	if r.TLS.CAFile == "" && cfg.TLS != nil {
		r.TLS.CAFile = cfg.TLS.CAFile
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
	for name, raw := range map[string]string{"publicUrl": cfg.PublicURL, "consoleUrl": cfg.ConsoleURL} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || !netguard.IsSecureURL(u) || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
			return fmt.Errorf("%s must be an https origin (or http on loopback) without a path", name)
		}
	}
	switch {
	case cfg.PublicURL == "":
		return errors.New("authorizationServer requires publicUrl")
	case cfg.SecretKey.IsZero():
		return errors.New("authorizationServer requires secretKey (32 bytes, base64 or hex)")
	case cfg.Listen == "":
		return errors.New("authorizationServer needs HTTP mode (listen)")
	case cfg.Storage.IsMemory():
		return errors.New("authorizationServer keeps clients and tokens in the database: disable storage.memory")
	case cfg.OIDC != nil:
		return errors.New("oidc and authorizationServer both publish /mcp's authorization server: keep one")
	}
	for _, r := range a.RedirectURIs {
		u, err := url.Parse(r)
		insecure := u != nil && (u.Scheme == "http" && !netguard.IsLoopbackHost(u.Hostname()) || u.Scheme == "javascript" || u.Scheme == "data")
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
	if o.SpecFile == "" && len(o.SpecData) == 0 {
		return fmt.Errorf("upstream %q: openapi requires specFile or inline spec", name)
	}
	if o.SpecFile != "" {
		o.SpecFile = relative(base, o.SpecFile)
	}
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

var (
	envVarNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	secretRefPrefixes = []string{
		broker.SecretPrefixStore, broker.SecretPrefixEnv, broker.SecretPrefixVault,
		broker.SecretPrefixOAuth, broker.SecretPrefixExec,
	}
)

func validSecretRef(ref string) bool {
	for _, p := range secretRefPrefixes {
		if strings.HasPrefix(ref, p) && len(ref) > len(p) {
			return true
		}
	}
	return false
}

// checkUpstream validates transport-specific endpoint/container rules, gives an https
// upstream that sets no TLS files of its own the shared tls defaults, and
// resolves paths.
func checkUpstream(base, name string, source *Upstream, defaults *TLS) error {
	if source.Transport == broker.TransportStdio {
		c := source.Container
		if c == nil || strings.TrimSpace(c.Image) == "" || strings.ContainsAny(c.Image, " \t\r\n") {
			return fmt.Errorf("upstream %q: container.image is required and cannot contain whitespace", name)
		}
		if c.Path != "" && !strings.HasPrefix(c.Path, "/") {
			return fmt.Errorf("upstream %q: container.path must start with /", name)
		}
		for k := range c.Env {
			if !envVarNamePattern.MatchString(k) || ReservedEnv(k) {
				return fmt.Errorf("upstream %q: invalid container env key %q", name, k)
			}
		}
		for k, ref := range c.SecretEnv {
			if !envVarNamePattern.MatchString(k) || ReservedEnv(k) {
				return fmt.Errorf("upstream %q: invalid container secretEnv key %q", name, k)
			}
			if !validSecretRef(ref) {
				return fmt.Errorf("upstream %q: invalid container secretEnv reference %q", name, ref)
			}
		}
		if len(c.EgressAllow) > 0 {
			if c.Network != "isolated" {
				return fmt.Errorf("upstream %q: container.egressAllow is only supported when network is isolated", name)
			}
			for _, entry := range c.EgressAllow {
				if _, err := brokercp.ParseEgressRule(entry); err != nil {
					return fmt.Errorf("upstream %q: container.egressAllow %w", name, err)
				}
			}
		}
		if len(c.Mounts) > 0 {
			if err := brokercp.ValidateRunnerMounts(c.Mounts); err != nil {
				return fmt.Errorf("upstream %q: container.mounts: %w", name, err)
			}
		}
		return nil
	}
	if err := checkOpenAPI(base, name, source.OpenAPI); err != nil {
		return err
	}
	if err := checkTLSPaths(base, "upstream "+name+".tls", source.TLS); err != nil {
		return err
	}
	endpoint, err := url.Parse(source.Endpoint)
	if err != nil || endpoint.User != nil || endpoint.Fragment != "" {
		return fmt.Errorf("invalid endpoint for upstream %q", name)
	}
	credential := source.SecretRef != ""
	if endpoint.Scheme == "http" && credential {
		return fmt.Errorf("upstream %q requires an HTTPS endpoint when credentials are configured", name)
	}
	hasTLS := source.TLS != nil && (source.TLS.CAFile != "" || source.TLS.CertFile != "" || source.TLS.KeyFile != "")
	plainAllowed := endpoint.Scheme == "http" && !credential && !hasTLS
	if endpoint.Hostname() == "" || (endpoint.Scheme != "https" && !plainAllowed) {
		return fmt.Errorf("invalid endpoint for upstream %q", name)
	}
	ApplyDefaultTLS(source, defaults)
	reserved := source.Header == "Host" || source.Header == "Cookie"
	if source.Header != "" && (!credential || http.CanonicalHeaderKey(source.Header) != source.Header || reserved) {
		return fmt.Errorf("invalid auth header for upstream %q", name)
	}
	return nil
}

var dynamicUpstreamName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

var dynamicValidator = validator.New(validator.WithRequiredStructEnabled())

// ValidateDynamicUpstream checks a DB-managed upstream and its rules before
// persistence or overlay merge.
func ValidateDynamicUpstream(cfg Config, name string, u *Upstream, rules []Rule) error {
	if !dynamicUpstreamName.MatchString(name) {
		return fmt.Errorf("invalid upstream name %q", name)
	}
	if u == nil {
		return errors.New("upstream configuration is required")
	}
	if err := dynamicValidator.Struct(u); err != nil {
		return err
	}
	if u.TLS != nil && (u.TLS.CAFile != "" || u.TLS.CertFile != "" || u.TLS.KeyFile != "") {
		return errors.New("dynamic upstreams cannot configure host TLS file paths")
	}
	if u.OpenAPI != nil && u.OpenAPI.SpecFile != "" {
		return errors.New("dynamic OpenAPI upstreams must use inline specData, not specFile")
	}
	if u.Transport == broker.TransportOpenAPI && (u.OpenAPI == nil || len(u.OpenAPI.SpecData) == 0) {
		return errors.New("openapi spec content is required")
	}
	if err := checkUpstream("", name, u, nil); err != nil {
		return err
	}
	tmp := Config{
		Upstreams: map[string]Upstream{name: *u},
		Rules:     rules,
	}
	for i, r := range rules {
		if err := dynamicValidator.Struct(r); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
		if r.Upstream != name {
			return fmt.Errorf("rule %d must target upstream %q", i+1, name)
		}
		if r.Access == string(broker.AccessWrite) && strings.TrimSpace(r.Impact) == "" {
			return fmt.Errorf("rule %d: write access requires impact", i+1)
		}
	}
	return checkRules(&tmp)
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
	return wildcard(ha) || wildcard(hb) || strings.EqualFold(ha, hb) || netguard.IsLoopbackHost(ha) && netguard.IsLoopbackHost(hb)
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

func checkA2A(cfg *Config) error {
	if cfg.A2A == nil {
		return nil
	}
	if cfg.PublicURL != "" {
		u, err := url.Parse(cfg.PublicURL)
		if err != nil || !netguard.IsSecureURL(u) {
			return errors.New("publicUrl must be https (http only for localhost)")
		}
	}
	base := filepath.Dir(cfg.Path)
	for _, name := range slices.Sorted(maps.Keys(cfg.A2A.Agents)) {
		agent := cfg.A2A.Agents[name]
		u, err := url.Parse(agent.Endpoint)
		if err != nil || !netguard.IsSecureURL(u) {
			return fmt.Errorf("a2a.agents.%s.endpoint must be https (http only for localhost)", name)
		}
		if err := checkTLSPaths(base, "a2a.agents."+name+".tls", agent.TLS); err != nil {
			return err
		}
	}
	return nil
}

func checkLLM(cfg *Config) error {
	if cfg.LLM == nil {
		return nil
	}
	base := filepath.Dir(cfg.Path)
	for _, name := range slices.Sorted(maps.Keys(cfg.LLM.Providers)) {
		prov := cfg.LLM.Providers[name]
		u, err := url.Parse(prov.BaseURL)
		if err != nil || !netguard.IsSecureURL(u) {
			return fmt.Errorf("llm.providers.%s.baseUrl must be https (http only for localhost)", name)
		}
		if err := checkTLSPaths(base, "llm.providers."+name+".tls", prov.TLS); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.LLM.Routes)) {
		if err := ValidateLLMRoute(name, cfg.LLM.Routes[name], cfg.LLM.Providers); err != nil {
			return err
		}
	}
	return nil
}

// ValidateLLMRoute checks target fields and provider references.
func ValidateLLMRoute(name string, route LLMRoute, providers map[string]LLMProvider) error {
	if name == "" || len(route.Targets) == 0 {
		return errors.New("LLM route requires a name and targets")
	}
	for i, target := range route.Targets {
		if strings.TrimSpace(target.Model) == "" || target.Weight < 0 || target.Weight > 1000 ||
			target.Priority < 0 || target.Priority > 100 {
			return fmt.Errorf("llm.routes.%s.targets[%d] has an invalid model, weight or priority", name, i)
		}
		if _, ok := providers[target.Provider]; !ok {
			return fmt.Errorf("llm.routes.%s.targets[%d] references unknown provider %q", name, i, target.Provider)
		}
	}
	return nil
}
