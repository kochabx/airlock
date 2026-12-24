package controlplane

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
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
		checkUpstreams, checkRules, checkRoles, checkAgent, checkApproval, checkA2A, checkLLM, checkEgress,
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
func SameSocket(a, b string) bool {
	ha, pa, errA := net.SplitHostPort(a)
	hb, pb, errB := net.SplitHostPort(b)
	if errA != nil || errB != nil || pa != pb {
		return false
	}
	wildcard := func(h string) bool { ip := net.ParseIP(h); return h == "" || ip != nil && ip.IsUnspecified() }
	return wildcard(ha) || wildcard(hb) || strings.EqualFold(ha, hb) || netguard.IsLoopbackHost(ha) && netguard.IsLoopbackHost(hb)
}

