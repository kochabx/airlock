package controlplane

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"github.com/go-playground/validator/v10"
)

type Plugins struct {
	Directory string                 `json:"directory"`
	Enabled   []string               `json:"enabled"`
	Grant     map[string]PluginGrant `json:"grant"`
	// PublicKeyFile is an Ed25519 PEM or base64 ML-DSA-65 key that plugin.sig
	// files must verify against. RequireSignature rejects unsigned plugins.
	PublicKeyFile    string `json:"publicKeyFile"`
	RequireSignature bool   `json:"requireSignature"`
}
type PluginGrant struct {
	Capabilities []string          `json:"capabilities"`
	Credentials  map[string]string `json:"credentials"`
}

type Config struct {
	Plugins Plugins `json:"plugins"`

	Telemetry bool `json:"telemetry"`
	// Metrics serves Prometheus /metrics on its own listener, meant for an
	// internal network; token adds bearer authentication.
	Metrics *Metrics `json:"metrics"`
	Listen  string   `json:"listen" validate:"omitempty,hostname_port"`
	// AdminListen moves the review, admin and console routes (/approvals,
	// /grants, /admin, /ui) to their own listener; listen then serves only
	// /mcp and the health probes. Empty keeps one shared port (development).
	AdminListen   string       `json:"adminListen" validate:"omitempty,hostname_port"`
	ApproverToken SecretString `json:"approverToken"`
	AuthToken     SecretString `json:"authToken"`
	Principal     string       `json:"principal" validate:"required"`
	Agent         string       `json:"agent" validate:"required"`
	Environment   string       `json:"environment" validate:"required"`
	// Servers and capabilities come from upstreamsFile / exportsFile, or are
	// written inline below in this file; each pair is one or the other.
	UpstreamsFile   string              `json:"upstreamsFile"`
	ExportsFile     string              `json:"exportsFile"`
	ExportsLockFile string              `json:"exportsLockFile"`
	AuditFile       string              `json:"auditFile"`
	AuditStderr     bool                `json:"auditStderr"`
	LogFile         string              `json:"logFile"`
	AuditFailure    string              `json:"auditFailure" validate:"oneof=block warn"`
	Namespaces      []string            `json:"namespaces" validate:"required,min=1,dive,required"`
	AssetsFile      string              `json:"assetsFile"`
	AdminToken      SecretString        `json:"adminToken"`
	Identities      []Identity          `json:"identities" validate:"dive"`
	Reviewers       []Identity          `json:"reviewers" validate:"dive"`
	OIDC            *OIDC               `json:"oidc"`
	TLS             *TLS                `json:"tls"`
	Policy          Policy              `json:"policy"`
	Approval        Approval            `json:"approval"`
	Redis           *Redis              `json:"redis"`
	Limits          Limits              `json:"limits"`
	Egress          Egress              `json:"egress"`
	Secrets         Secrets             `json:"secrets"`
	Audit           Audit               `json:"audit"`
	Upstreams       map[string]Upstream `json:"upstreams" validate:"dive"`
	Tools           []Tool              `json:"tools" validate:"dive"`
	Resources       []Resource          `json:"resources" validate:"dive"`
	Prompts         []Prompt            `json:"prompts" validate:"dive"`
	// Rules are the batch exposure rules; Lock is the pinned descriptor set
	// they expand from. Expanded tools are already in Tools.
	Rules []Rule `json:"rules" validate:"dive"`
	Lock  *Lock  `json:"-"`
	// Path is the file the configuration was loaded from, for reloads.
	Path string `json:"-"`
}

// Identity maps one credential to a principal. Token identities reference
// the token as ${VAR}; mTLS identities name the certificate subject common
// name.
type Identity struct {
	Token        SecretString `json:"token"`
	CommonName   string       `json:"commonName"`
	Subject      string       `json:"subject" validate:"required"`
	Agent        string       `json:"agent"`
	Tenant       string       `json:"tenant"`
	Roles        []string     `json:"roles"`
	Environments []string     `json:"environments"`
	// Reviewers only: the base32 TOTP secret, and the Feishu/Lark open_id
	// whose card clicks act as this reviewer.
	TOTPSecret SecretString `json:"totpSecret"`
	LarkOpenID string       `json:"larkOpenId"`
}

type Metrics struct {
	Listen string       `json:"listen" validate:"required,hostname_port"`
	Token  SecretString `json:"token"`
}

type OIDC struct {
	Issuer            string `json:"issuer" validate:"required,url"`
	Audience          string `json:"audience" validate:"required"`
	JWKSURL           string `json:"jwksUrl" validate:"required,url"`
	SubjectClaim      string `json:"subjectClaim"`
	AgentClaim        string `json:"agentClaim"`
	TenantClaim       string `json:"tenantClaim"`
	RolesClaim        string `json:"rolesClaim"`
	EnvironmentsClaim string `json:"environmentsClaim"`
	// UI* enable SSO for the `serve --ui` console: a backend-for-frontend
	// Authorization Code + PKCE login whose session lives in an encrypted
	// HttpOnly cookie. Access tokens must be JWTs for audience above.
	UIClientID     string       `json:"uiClientId"`
	UIClientSecret SecretString `json:"uiClientSecret"`
	UIRedirectURL  string       `json:"uiRedirectUrl" validate:"required_with=UIClientID,omitempty,url"`
	UIScopes       []string     `json:"uiScopes" validate:"dive,required,max=128"`
	// UISessionKey is a 32-byte AES-256-GCM key (base64 or hex) for the
	// cookies; required with several replicas, random per process otherwise.
	UISessionKey SecretString `json:"uiSessionKey"`
}

// TLS is the inbound listener certificate (reloaded when the files change)
// plus the requirements every non-loopback HTTP server must meet.
type TLS struct {
	CertFile     string `json:"certFile" validate:"required"`
	KeyFile      string `json:"keyFile" validate:"required"`
	ClientCAFile string `json:"clientCaFile"`
	// RequireDownstreamTLS rejects http:// servers; RequireDownstreamMTLS
	// also requires certFile/keyFile on them. Loopback servers are exempt.
	RequireDownstreamTLS  bool `json:"requireDownstreamTls"`
	RequireDownstreamMTLS bool `json:"requireDownstreamMtls"`
}

// Policy configures layered OPA policy sources beyond the embedded platform layers.
type Policy struct {
	Directory     string `json:"directory"`
	BundleURL     string `json:"bundleUrl" validate:"omitempty,url"`
	PublicKeyFile string `json:"publicKeyFile"`
	// MLDSAPublicKeyFile requires a detached ML-DSA-65 signature as well.
	MLDSAPublicKeyFile string `json:"mldsaPublicKeyFile"`
	PollSeconds        int    `json:"pollSeconds" validate:"min=0,max=86400"`
	ShadowDir          string `json:"shadowDirectory"`
}

type Approval struct {
	Store            string       `json:"store" validate:"omitempty,oneof=memory sqlite postgres"`
	Path             string       `json:"path"`
	DSN              SecretString `json:"dsn"`
	ReconcileSeconds int          `json:"reconcileSeconds" validate:"min=0,max=3600"`
	Notify           []Notify     `json:"notify" validate:"dive"`
	// ReviewURL is the page notifications link to, with ?plan=<id> added:
	// normally the console, https://<adminListen host>/ui/.
	ReviewURL string `json:"reviewUrl" validate:"omitempty,url"`
	// Lark posts approval cards to Feishu/Lark and takes clicks over the
	// app's WebSocket connection (no inbound port).
	Lark *Lark `json:"lark"`
	// JITMaxSeconds caps access windows (default 14400, at most 86400).
	JITMaxSeconds int `json:"jitMaxSeconds" validate:"min=0,max=86400"`
	// EncryptionKey is a 32-byte key (base64 or hex) that encrypts plan
	// documents in sqlite/postgres stores.
	// RequireEncryption refuses to start without it and refuses plaintext
	// documents.
	EncryptionKey     SecretString `json:"encryptionKey"`
	RequireEncryption bool         `json:"requireEncryption"`
	// AutoExecute runs a plan in the background as soon as it is approved;
	// the agent polls gateway.plan_status instead of calling execute_plan.
	AutoExecute bool `json:"autoExecute"`
	// RequireTOTP makes every approve and break-glass carry a valid TOTP
	// code of a reviewer that has totpSecret.
	RequireTOTP bool `json:"requireTotp"`
}

// Lark is a self-built Feishu/Lark app. Domain is feishu (open.feishu.cn),
// lark (open.larksuite.com) or an https base URL of a private deployment.
type Lark struct {
	Domain        string       `json:"domain"`
	AppID         SecretString `json:"appId"`
	AppSecret     SecretString `json:"appSecret"`
	ReceiveIDType string       `json:"receiveIdType" validate:"oneof=chat_id open_id"`
	ReceiveID     string       `json:"receiveId" validate:"required"`
}

type Notify struct {
	Type string       `json:"type" validate:"oneof=slack feishu dingtalk wecom webhook"`
	URL  SecretString `json:"url"`
	// Events this channel receives (default approval_requested, break_glass).
	Events []string `json:"events" validate:"dive,oneof=approval_requested break_glass approved rejected expired succeeded failed unknown"`
	// Secret is the signing secret: HMAC headers for webhook, the bot
	// signature for feishu and dingtalk.
	Secret SecretString `json:"secret"`
}

type Redis struct {
	Address  string       `json:"address" validate:"required,hostname_port"`
	Password SecretString `json:"password"`
	DB       int          `json:"db" validate:"min=0,max=15"`
	// TLS connects with TLS; caFile adds roots, certFile/keyFile present a
	// client certificate (mTLS) that is reloaded when the files change.
	TLS      bool   `json:"tls"`
	CAFile   string `json:"caFile"`
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
}

// Limits are cluster-wide rate limits per second; zero disables a dimension.
// MaxCallsPerSession and RepeatFailureLimit stop agents stuck in a loop:
// a call budget per MCP session, and a stop after the same tool with the
// same arguments failed this many times in a row.
type Limits struct {
	PerPrincipal       int `json:"perPrincipal" validate:"min=0"`
	PerTenant          int `json:"perTenant" validate:"min=0"`
	Global             int `json:"global" validate:"min=0"`
	MaxCallsPerSession int `json:"maxCallsPerSession" validate:"min=0"`
	RepeatFailureLimit int `json:"repeatFailureLimit" validate:"min=0,max=100"`
}

type Egress struct {
	PseudonymTTLSeconds int `json:"pseudonymTtlSeconds" validate:"min=0"`
	// CustomRules add redaction patterns for internal token formats.
	CustomRules []EgressRule `json:"customRules" validate:"dive"`
	// AllowKeys are extra field names whose random-looking values are not
	// secrets (on top of trace/request IDs, UIDs, commits and digests).
	AllowKeys []string `json:"allowKeys" validate:"dive,required"`
}

// EgressRule is one custom redaction pattern (Go RE2 syntax).
type EgressRule struct {
	Name    string `json:"name" validate:"required,max=64"`
	Pattern string `json:"pattern" validate:"required,max=1024"`
	// Profile is the lowest redaction profile that applies the rule.
	Profile string `json:"profile" validate:"omitempty,oneof=standard strict strict_pii_and_secrets"`
}

type Secrets struct {
	Vault *Vault `json:"vault"`
	// Static maps a secret reference to the environment variable holding it.
	Env map[string]string `json:"env"`
	// Exec maps a secret reference to a credential helper command that prints {"value": ..., "expires": ...}.
	Exec map[string][]string `json:"exec"`
}

type Vault struct {
	Address string       `json:"address" validate:"required,url"`
	Token   SecretString `json:"token"`
	CAFile  string       `json:"caFile"`
}

type Audit struct {
	HashChain     bool   `json:"hashChain"`
	ForensicsFile string `json:"forensicsFile"`
	// ForensicsPublicKeyFile holds the base64 HPKE public key that seals
	// forensic records; the private key stays offline.
	ForensicsPublicKeyFile string      `json:"forensicsPublicKeyFile"`
	ClickHouse             *ClickHouse `json:"clickhouse"`
	Syslog                 string      `json:"syslog"`
	// FlightRecorder snapshots the execution trace of slow or failed calls.
	FlightRecorder *FlightRecorder `json:"flightRecorder"`
}

type FlightRecorder struct {
	Directory string `json:"directory" validate:"required"`
	LatencyMS int    `json:"latencyMs" validate:"min=0"`
}

type ClickHouse struct {
	URL      string       `json:"url" validate:"required,url"`
	Table    string       `json:"table" validate:"required"`
	User     string       `json:"user"`
	Password SecretString `json:"password"`
}

// Server is one downstream MCP server, reached over stdio or Streamable HTTP.
type Upstream struct {
	CAFile string `json:"caFile" validate:"excluded_if=Transport stdio"`
	// CertFile/KeyFile present a client certificate (outbound mTLS).
	CertFile  string       `json:"certFile" validate:"excluded_if=Transport stdio"`
	KeyFile   string       `json:"keyFile" validate:"excluded_if=Transport stdio"`
	Timeout   int          `json:"timeoutSeconds" validate:"min=0,max=300,excluded_if=Transport stdio"`
	Transport string       `json:"transport" validate:"oneof=stdio http"`
	Endpoint  string       `json:"endpoint" validate:"required_unless=Transport stdio,excluded_if=Transport stdio"`
	Secret    SecretString `json:"secret"`
	SecretRef string       `json:"secretRef"`
	Header    string       `json:"header"`
	Command   string       `json:"command" validate:"required_if=Transport stdio,excluded_unless=Transport stdio"`
	Args      []string     `json:"args"`
	PassEnv   []string     `json:"passEnv"`
	Sandbox   *Sandbox     `json:"sandbox" validate:"excluded_unless=Transport stdio"`
	// In-flight call slots, pin re-check interval (negative
	// checks every call) and the largest HTTP response accepted.
	MaxConcurrency     int             `json:"maxConcurrency" validate:"min=0,max=4096"`
	SchemaCheckSeconds int             `json:"schemaCheckSeconds" validate:"min=-1,max=86400"`
	MaxResponseBytes   int64           `json:"maxResponseBytes" validate:"min=0"`
	CircuitBreaker     *CircuitBreaker `json:"circuitBreaker"`
}

// CircuitBreaker fails calls to an unhealthy MCP backend fast. Defaults:
// 5 consecutive failures, 30 s open, 1 half-open trial; failureThreshold -1 disables it.
type CircuitBreaker struct {
	FailureThreshold int `json:"failureThreshold" validate:"min=-1,max=1000"`
	OpenSeconds      int `json:"openSeconds" validate:"min=0,max=3600"`
	HalfOpenMaxCalls int `json:"halfOpenMaxCalls" validate:"min=0,max=100"`
}

// Sandbox isolates a local stdio MCP server.
type Sandbox struct {
	Namespaces   bool     `json:"namespaces"`
	Network      string   `json:"network" validate:"omitempty,oneof=none host"`
	Wrapper      []string `json:"wrapper"`
	MaxMemoryMB  int      `json:"maxMemoryMb" validate:"min=0"`
	MaxProcesses int      `json:"maxProcesses" validate:"min=0"`
	MaxOpenFiles int      `json:"maxOpenFiles" validate:"min=0"`
	WorkDir      string   `json:"workDir"`
}

type Tool struct {
	SchemaSHA256 string         `json:"schemaSha256" validate:"omitempty,len=64,hexadecimal"`
	Approval     bool           `json:"approval"`
	Impact       string         `json:"impact" validate:"required_if=Risk write"`
	Scope        string         `json:"scope" validate:"omitempty,oneof=namespace upstream"`
	Name         string         `json:"name" validate:"required"`
	Description  string         `json:"description" validate:"required"`
	Upstream     string         `json:"upstream" validate:"required"`
	Tool         string         `json:"tool" validate:"required"`
	Risk         string         `json:"risk" validate:"omitempty,oneof=read write destructive unknown"`
	Timeout      int            `json:"timeoutSeconds" validate:"min=0,max=300"`
	Retries      int            `json:"retries" validate:"min=0,max=3"`
	Concurrency  int            `json:"concurrency" validate:"min=0,max=128"`
	Rate         int            `json:"ratePerSecond" validate:"min=0,max=1000"`
	MaxBytes     int            `json:"maxBytes" validate:"min=0,max=1048576"`
	MaxLines     int            `json:"maxLines" validate:"min=0,max=10000"`
	MaxTokens    int            `json:"maxTokens" validate:"min=0,max=1000000"`
	RedactFields []string       `json:"redactFields"`
	InputSchema  map[string]any `json:"inputSchema" validate:"required"`
	Canonical    *Canonical     `json:"canonical"`
	SecretRef    string         `json:"secretRef"`
	Roles        []string       `json:"roles"`
	Tenants      []string       `json:"tenants"`
	// MCP write tools: preview with dryRunTool (default: the tool itself)
	// plus dryRunArgs; statusTool reports how an execution ended.
	DryRunTool string         `json:"dryRunTool"`
	DryRunArgs map[string]any `json:"dryRunArgs"`
	StatusTool string         `json:"statusTool"`
	// ParamLocks pin argument values: the exposed schema marks them const,
	// and calls that pass another value are rejected (paramLockMode reject,
	// the default) or overwritten (override) before canonicalization and
	// policy see them.
	ParamLocks    map[string]any `json:"paramLocks"`
	ParamLockMode string         `json:"paramLockMode" validate:"omitempty,oneof=reject override"`
	// Route is set on tools expanded from a rule with routeByArg.
	Route *RouteByArg `json:"-"`
}

// Canonical says how a tool argument is parsed into policy facts.
type Canonical struct {
	Kind string `json:"kind" validate:"oneof=shell sql k8s k8s_manifest promql logql redis"`
	Arg  string `json:"arg" validate:"required_unless=Kind k8s"`
	// Dialect of a sql argument: mysql (default); postgres is reserved.
	Dialect string `json:"dialect" validate:"omitempty,oneof=mysql postgres"`
	// RequiredLabels for promql/logql: a selector must match on at least one
	// of them (default: namespace, service, job, app).
	RequiredLabels []string `json:"requiredLabels" validate:"dive,required"`
	AssetArg       string   `json:"assetArg"`
	NamespaceArg   string   `json:"namespaceArg"`
	NameArg        string   `json:"nameArg"`
	Group          string   `json:"group"`
	Version        string   `json:"version"`
	Resource       string   `json:"resource" validate:"required_if=Kind k8s"`
	Verb           string   `json:"verb" validate:"required_if=Kind k8s"`
}

// Resource exposes downstream MCP resources whose URIs match an allow-list.
type Resource struct {
	Name        string   `json:"name" validate:"required"`
	Description string   `json:"description" validate:"required"`
	Upstream    string   `json:"upstream" validate:"required"`
	URITemplate string   `json:"uriTemplate" validate:"required"`
	Allow       []string `json:"allow" validate:"required,min=1"`
	MaxBytes    int      `json:"maxBytes" validate:"min=0,max=1048576"`
	Roles       []string `json:"roles"`
	Tenants     []string `json:"tenants"`
}

// Prompt exposes one downstream MCP prompt.
type Prompt struct {
	Name        string   `json:"name" validate:"required"`
	Description string   `json:"description" validate:"required"`
	Upstream    string   `json:"upstream" validate:"required"`
	Prompt      string   `json:"prompt" validate:"required"`
	Roles       []string `json:"roles"`
	Tenants     []string `json:"tenants"`
}

// LoadOptions adjusts Load for tooling.
type LoadOptions struct {
	// SkipLock loads rules without expanding them, for `capability sync`.
	SkipLock bool `json:"skipLock"`
}

// Load reads, validates and assembles the gateway configuration.
func Load(path string) (Config, error) { return LoadWith(path, LoadOptions{}) }

func LoadWith(path string, opts LoadOptions) (Config, error) {
	var cfg Config
	main := newViper(false)
	main.SetDefault("auditFailure", "block")
	for key, env := range envBindings {
		if err := main.BindEnv(key, env); err != nil {
			return cfg, err
		}
	}
	raw, err := readRooted(path)
	if err != nil {
		return cfg, err
	}
	if err := main.ReadConfig(bytes.NewReader(raw)); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	if err := main.UnmarshalExact(&cfg, decoderOptions); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	validate := validator.New(validator.WithRequiredStructEnabled())
	if err := validate.Struct(cfg); err != nil {
		return cfg, err
	}
	if cfg.AuditFile == "" && !cfg.AuditStderr && cfg.Audit.ClickHouse == nil && cfg.Audit.Syslog == "" {
		return cfg, fmt.Errorf("configure an audit sink")
	}
	base := filepath.Dir(path)
	if cfg.Plugins.Directory == "" {
		cfg.Plugins.Directory = "plugins"
	}
	cfg.Plugins.Directory = relative(base, cfg.Plugins.Directory)
	if cfg.Plugins.PublicKeyFile != "" {
		cfg.Plugins.PublicKeyFile = relative(base, cfg.Plugins.PublicKeyFile)
	} else if cfg.Plugins.RequireSignature {
		return cfg, errors.New("plugins.requireSignature needs plugins.publicKeyFile")
	}
	if cfg.AuditFile != "" {
		cfg.AuditFile = relative(base, cfg.AuditFile)
	}

	inlineServers := len(cfg.Upstreams) > 0
	inlineTools := len(cfg.Tools)+len(cfg.Rules)+len(cfg.Resources)+len(cfg.Prompts) > 0
	switch {
	case cfg.UpstreamsFile != "" && inlineServers:
		return cfg, errors.New("set either upstreamsFile or inline upstreams, not both")
	case cfg.UpstreamsFile == "" && !inlineServers:
		return cfg, errors.New("configure upstreamsFile or inline upstreams")
	case cfg.ExportsFile != "" && inlineTools:
		return cfg, errors.New("set either exportsFile or inline tools/rules/resources/prompts, not both")
	case cfg.ExportsFile == "" && !inlineTools:
		return cfg, errors.New("configure exportsFile or inline tools, rules, resources or prompts")
	}
	if cfg.UpstreamsFile != "" {
		cfg.UpstreamsFile = relative(base, cfg.UpstreamsFile)
		var sources struct {
			Upstreams map[string]Upstream `json:"upstreams" validate:"required,dive"`
		}
		if err := DecodeFile(cfg.UpstreamsFile, &sources); err != nil {
			return cfg, err
		}
		if err := validate.Struct(sources); err != nil {
			return cfg, err
		}
		cfg.Upstreams = sources.Upstreams
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Upstreams)) {
		source := cfg.Upstreams[name]
		if err := checkUpstream(base, name, &source, cfg.TLS); err != nil {
			return cfg, err
		}
		cfg.Upstreams[name] = source
	}
	if cfg.ExportsFile != "" {
		cfg.ExportsFile = relative(base, cfg.ExportsFile)
		var exposure struct {
			Tools     []Tool     `json:"tools" validate:"dive"`
			Rules     []Rule     `json:"rules" validate:"dive"`
			Resources []Resource `json:"resources" validate:"dive"`
			Prompts   []Prompt   `json:"prompts" validate:"dive"`
		}
		if err := DecodeFile(cfg.ExportsFile, &exposure); err != nil {
			return cfg, err
		}
		if err := validate.Struct(exposure); err != nil {
			return cfg, err
		}
		if len(exposure.Tools)+len(exposure.Rules)+len(exposure.Resources)+len(exposure.Prompts) == 0 {
			return cfg, fmt.Errorf("capabilities file declares no tools, rules, resources or prompts")
		}
		cfg.Tools, cfg.Rules, cfg.Resources, cfg.Prompts = exposure.Tools, exposure.Rules, exposure.Resources, exposure.Prompts
	}
	cfg.Path = path
	switch {
	case cfg.ExportsLockFile != "":
		cfg.ExportsLockFile = relative(base, cfg.ExportsLockFile)
	case cfg.ExportsFile != "":
		cfg.ExportsLockFile = LockPath(cfg.ExportsFile)
	default:
		cfg.ExportsLockFile = LockPath(path)
	}
	for i, rule := range cfg.Rules {
		for _, server := range rule.Upstreams() {
			if _, ok := cfg.Upstreams[server]; !ok {
				return cfg, fmt.Errorf("rule %d references unknown upstream %q", i+1, server)
			}
		}
		if err := rule.checkRoute(); err != nil {
			return cfg, fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	if len(cfg.Rules) > 0 && !opts.SkipLock {
		if cfg.Lock, err = ReadLock(cfg.ExportsLockFile); err != nil {
			return cfg, fmt.Errorf("tools lock: %w", err)
		}
		explicit := map[string]bool{}
		for _, t := range cfg.Tools {
			explicit[t.Name] = true
		}
		expanded, err := ExpandRules(cfg.Rules, cfg.Lock, explicit)
		if err != nil {
			return cfg, err
		}
		cfg.Tools = append(cfg.Tools, expanded...)
	}
	if cfg.Audit.FlightRecorder != nil {
		cfg.Audit.FlightRecorder.Directory = relative(base, cfg.Audit.FlightRecorder.Directory)
	}
	for _, field := range []*string{&cfg.AssetsFile, &cfg.Policy.Directory, &cfg.Policy.PublicKeyFile, &cfg.Policy.MLDSAPublicKeyFile, &cfg.Policy.ShadowDir, &cfg.Approval.Path, &cfg.LogFile, &cfg.Audit.ForensicsFile, &cfg.Audit.ForensicsPublicKeyFile} {
		if *field != "" {
			*field = relative(base, *field)
		}
	}
	if cfg.TLS != nil {
		for _, field := range []*string{&cfg.TLS.CertFile, &cfg.TLS.KeyFile, &cfg.TLS.ClientCAFile} {
			if *field != "" {
				*field = relative(base, *field)
			}
		}
	}
	for _, id := range cfg.Identities {
		if !id.TOTPSecret.IsZero() || id.LarkOpenID != "" {
			return cfg, fmt.Errorf("identity %q: totpSecret and larkOpenId belong to reviewers", id.Subject)
		}
	}
	if cfg.Approval.RequireTOTP && !slices.ContainsFunc(cfg.Reviewers, func(r Identity) bool { return !r.TOTPSecret.IsZero() }) {
		return cfg, fmt.Errorf("approval.requireTotp needs at least one reviewer with totpSecret")
	}
	if r := cfg.Approval.ReviewURL; r != "" {
		if u, err := url.Parse(r); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			return cfg, fmt.Errorf("approval.reviewUrl must be an http(s) URL such as https://airlock.example/ui/")
		}
	}
	if cfg.AdminListen != "" {
		if cfg.Listen == "" {
			return cfg, fmt.Errorf("adminListen needs listen (HTTP mode)")
		}
		if SameSocket(cfg.AdminListen, cfg.Listen) {
			return cfg, fmt.Errorf("adminListen %q must differ from listen %q", cfg.AdminListen, cfg.Listen)
		}
		if cfg.Metrics != nil && SameSocket(cfg.AdminListen, cfg.Metrics.Listen) {
			return cfg, fmt.Errorf("adminListen %q must differ from metrics.listen %q", cfg.AdminListen, cfg.Metrics.Listen)
		}
	}
	if o := cfg.OIDC; o != nil && o.UIClientID == "" && (!o.UIClientSecret.IsZero() || o.UIRedirectURL != "" || len(o.UIScopes) > 0 || !o.UISessionKey.IsZero()) {
		return cfg, fmt.Errorf("oidc.ui* settings need oidc.uiClientId")
	}
	if o := cfg.OIDC; o != nil && o.UIClientID != "" {
		u, err := url.Parse(o.UIRedirectURL)
		if err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && Loopback(u.Hostname()))) || u.Path != "/ui/auth/callback" || u.RawQuery != "" || u.Fragment != "" {
			return cfg, fmt.Errorf("oidc.uiRedirectUrl must be https://<gateway>/ui/auth/callback (http only for localhost)")
		}
	}
	if cfg.Approval.RequireEncryption && cfg.Approval.EncryptionKey.IsZero() {
		return cfg, fmt.Errorf("approval.requireEncryption needs approval.encryptionKey")
	}
	if l := cfg.Approval.Lark; l != nil {
		if l.AppID.IsZero() || l.AppSecret.IsZero() {
			return cfg, fmt.Errorf("approval.lark needs appId and appSecret")
		}
		if u, err := url.Parse(l.Domain); l.Domain != "" && l.Domain != "feishu" && l.Domain != "lark" && (err != nil || u.Scheme != "https" || u.Host == "") {
			return cfg, fmt.Errorf("approval.lark.domain must be feishu, lark or an https URL")
		}
		if !slices.ContainsFunc(cfg.Reviewers, func(r Identity) bool { return r.LarkOpenID != "" }) {
			return cfg, fmt.Errorf("approval.lark needs at least one reviewer with larkOpenId")
		}
	}
	for i, n := range cfg.Approval.Notify {
		if n.URL.IsZero() {
			return cfg, fmt.Errorf("approval.notify[%d]: url is required", i)
		}
		if !n.Secret.IsZero() && (n.Type == "slack" || n.Type == "wecom") {
			return cfg, fmt.Errorf("approval.notify[%d]: %s webhooks have no request signing; remove secret", i, n.Type)
		}
	}
	if v := cfg.Secrets.Vault; v != nil && v.Token.IsZero() {
		return cfg, fmt.Errorf("secrets.vault.token is required")
	}
	if r := cfg.Redis; r != nil {
		if (r.CertFile == "") != (r.KeyFile == "") {
			return cfg, fmt.Errorf("redis certFile and keyFile must be set together")
		}
		if !r.TLS && r.CAFile+r.CertFile != "" {
			return cfg, fmt.Errorf("redis caFile and certFile require tls: true")
		}
		for _, field := range []*string{&r.CAFile, &r.CertFile, &r.KeyFile} {
			if *field != "" {
				*field = relative(base, *field)
			}
		}
	}
	if cfg.Approval.Store == "sqlite" && cfg.Approval.Path == "" || cfg.Approval.Store == "postgres" && cfg.Approval.DSN.IsZero() {
		return cfg, fmt.Errorf("approval store %q needs a path or dsn", cfg.Approval.Store)
	}
	if cfg.Audit.ForensicsFile != "" && cfg.Audit.ForensicsPublicKeyFile == "" {
		return cfg, fmt.Errorf("forensicsFile requires forensicsPublicKeyFile")
	}
	return cfg, nil
}

// checkUpstream validates transport-specific endpoint rules, the inbound
// TLS section's downstream requirements, and resolves paths.
func checkUpstream(base, name string, source *Upstream, inbound *TLS) error {
	if source.Transport == "stdio" {
		if !source.Secret.IsZero() {
			return fmt.Errorf("upstream %q: secret is for http upstreams; stdio servers get credentials through passEnv", name)
		}
		if !filepath.IsAbs(source.Command) {
			return fmt.Errorf("upstream %q command must be absolute", name)
		}
		return nil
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
	if endpoint.Hostname() == "" || (endpoint.Scheme != "https" && (endpoint.Scheme != "http" || credential || source.CAFile != "" || source.CertFile != "")) {
		return fmt.Errorf("invalid endpoint for upstream %q", name)
	}
	if inbound != nil && !Loopback(endpoint.Hostname()) {
		if inbound.RequireDownstreamTLS && endpoint.Scheme != "https" {
			return fmt.Errorf("upstream %q uses plaintext http but tls.requireDownstreamTls is set", name)
		}
		if inbound.RequireDownstreamMTLS && (endpoint.Scheme != "https" || source.CertFile == "") {
			return fmt.Errorf("upstream %q has no client certificate but tls.requireDownstreamMtls is set", name)
		}
	}
	if source.Header != "" && (!credential || http.CanonicalHeaderKey(source.Header) != source.Header || source.Header == "Host" || source.Header == "Cookie") {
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

func relative(base, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(base, path)
}

// Files lists every file the configuration was assembled from.
func (c Config) Files() []string {
	files := []string{c.Path}
	for _, f := range []string{c.UpstreamsFile, c.ExportsFile} {
		if f != "" {
			files = append(files, f)
		}
	}
	if len(c.Rules) > 0 {
		files = append(files, c.ExportsLockFile)
	}
	if c.AssetsFile != "" {
		files = append(files, c.AssetsFile)
	}
	return files
}
