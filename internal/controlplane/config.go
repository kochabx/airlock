package controlplane

import (
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker/protocol"
)

// Configuration model: the types airlock.yaml, upstreams.yaml and
// exports.yaml decode into. Loading lives in load.go, cross-field checks in
// validate.go.

type Plugins struct {
	Directory string                 `json:"directory"`
	Items     map[string]PluginGrant `json:"items"`
	// PublicKeyFile is an Ed25519 PEM or base64 ML-DSA-65 key that plugin.sig
	// files must verify against. RequireSignature rejects unsigned plugins.
	PublicKeyFile    string `json:"publicKeyFile"`
	RequireSignature bool   `json:"requireSignature"`
}

// EnabledNames returns the sorted names of enabled plugins.
func (p Plugins) EnabledNames() []string {
	out := make([]string, 0, len(p.Items))
	for name := range p.Items {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

type PluginGrant struct {
	Capabilities []string          `json:"capabilities"`
	Credentials  map[string]string `json:"credentials"`
}

// Agent tunes how tools are shown to agents and how their calls and
// results are shaped. Every part is off by default: all tools are listed,
// results are returned inline and loops use the plain repeat-failure limit.
type Agent struct {
	Discovery AgentDiscovery `json:"discovery"`
	Responses AgentResponses `json:"responses"`
	Calls     AgentCalls     `json:"calls"`
}

// Discovery modes.
const (
	DiscoveryFull   = "full"
	DiscoverySearch = "search"
)

// AgentDiscovery decides what tools/list shows. In search mode only the
// AlwaysList globs and the gateway meta tools are listed; agents find the
// rest with gateway.search_tools and run them via gateway.call_tool.
type AgentDiscovery struct {
	Mode       string   `json:"mode" validate:"omitempty,oneof=full search"`
	AlwaysList []string `json:"alwaysList" validate:"dive,required"`
	MaxResults int      `json:"maxResults" validate:"min=0,max=25"`
	// CompactDescriptions shortens listed tool descriptions and schemas.
	CompactDescriptions bool `json:"compactDescriptions"`
}

// Search reports whether tools are found through gateway.search_tools.
func (d AgentDiscovery) Search() bool { return d.Mode == DiscoverySearch }

type AgentResponses struct {
	LargeResults LargeResults `json:"largeResults"`
	// MaxResponseBytes bounds the serialized response envelope for downstream results.
	MaxResponseBytes int `json:"maxResponseBytes" validate:"omitempty,min=1024"`
}

// Large result modes.
const (
	LargeResultsInline   = "inline"
	LargeResultsArtifact = "artifact"
)

// DefaultLargeResultBytes is the default artifact threshold.
const DefaultLargeResultBytes = 32 << 10

// LargeResults in artifact mode replaces a result above ThresholdBytes with
// a reference readable through read_artifact.
type LargeResults struct {
	Mode           string `json:"mode" validate:"omitempty,oneof=inline artifact"`
	ThresholdBytes int    `json:"thresholdBytes" validate:"omitempty,min=1024,max=1048576"`
}

// Artifacts reports whether large results become artifacts.
func (l LargeResults) Artifacts() bool { return l.Mode == LargeResultsArtifact }

// Threshold is ThresholdBytes or its default.
func (l LargeResults) Threshold() int {
	if l.ThresholdBytes > 0 {
		return l.ThresholdBytes
	}
	return DefaultLargeResultBytes
}

type AgentCalls struct {
	Composites []protocol.Composite `json:"composites"`
}

// Stdio is the fixed identity of the local caller in stdio mode.
type Stdio struct {
	Roles     []string `json:"roles" validate:"dive,required"`
	Principal string   `json:"principal" env:"AIRLOCK_PRINCIPAL"`
	Agent     string   `json:"agent" env:"AIRLOCK_AGENT"`
}

type Config struct {
	Roles   map[string]Role `json:"roles" sync:"hot"`
	Agent   Agent           `json:"agent" sync:"agent"`
	Plugins Plugins         `json:"plugins"`

	Telemetry bool `json:"telemetry"`
	// Metrics serves Prometheus /metrics on its own listener, meant for an
	// internal network; token adds bearer authentication.
	Metrics *Metrics `json:"metrics"`
	Listen  string   `json:"listen" validate:"omitempty,hostname_port"`
	// AdminListen moves the review, admin and console routes (/approvals,
	// /grants, /admin, /ui) to their own listener; listen then serves only
	// /mcp and the health probes. Empty keeps one shared port (development).
	AdminListen string `json:"adminListen" validate:"omitempty,hostname_port"`
	// TrustedProxies are the addresses or CIDRs of reverse proxies whose
	// X-Forwarded-For is believed when deriving a client address (sign-in
	// rate limits). Empty trusts none: the TCP peer address is used.
	TrustedProxies []string `json:"trustedProxies" validate:"dive,cidr|ip"`
	// PublicURL is the public origin of the data plane (/mcp, /.well-known/*, /a2a).
	PublicURL string `json:"publicUrl" validate:"omitempty,url"`
	// ConsoleURL is the public origin of the management console (/ui/, OIDC callback);
	// when omitted it defaults to PublicURL.
	ConsoleURL string `json:"consoleUrl" validate:"omitempty,url"`
	// SecretKey is the single 32-byte root key (base64 or hex) from which
	// domain-separated subkeys are derived via HKDF-SHA256 for plans, TOTP,
	// dynamic upstream secrets, console sessions and OAuth tokens.
	SecretKey SecretString `json:"secretKey"`
	// IAMSignPublicKey optionally pins an Ed25519 public key (hex or base64)
	// for verifying server-side `airlock iam sign` signatures; when empty,
	// HMAC-SHA256 derived from SecretKey is used.
	IAMSignPublicKey string `json:"iamSignPublicKey"`
	// Stdio identifies the single local caller in stdio mode (no listen);
	// over HTTP every caller authenticates as itself.
	Stdio       Stdio  `json:"stdio"`
	Environment string `json:"environment" validate:"required"`
	// Servers and capabilities come from upstreamsFile / exportsFile, or are
	// written inline below in this file; each pair is one or the other.
	UpstreamsFile string `json:"upstreamsFile" sync:"hot"`
	ExportsFile   string `json:"exportsFile" sync:"hot"`
	LogFile       string `json:"logFile"`
	AssetsFile    string `json:"assetsFile" sync:"hot"`
	// Users, their roles, TOTP and API tokens live in the account store
	// (the approval database), managed in the console; OIDC adds SSO.
	OIDC *OIDC `json:"oidc"`
	// AuthorizationServer turns on the built-in OAuth 2.1 server for MCP
	// clients (serve --ui; sign-in and consent use the console).
	AuthorizationServer *AuthorizationServer `json:"authorizationServer"`
	// A2A enables the optional Agent-to-Agent (A2A) protocol gateway.
	A2A *A2A `json:"a2a" sync:"presence"`
	// LLM enables the optional multi-provider LLM routing & streaming DLP proxy.
	LLM       *LLM                `json:"llm" sync:"presence"`
	Runtime   *Runtime            `json:"runtime"`
	TLS       *TLS                `json:"tls"`
	Policy    Policy              `json:"policy"`
	Approval  Approval            `json:"approval"`
	Storage   Storage             `json:"storage"`
	Limits    Limits              `json:"limits" sync:"hot"`
	Egress    Egress              `json:"egress" sync:"hot"`
	Secrets   Secrets             `json:"secrets"`
	Audit     Audit               `json:"audit"`
	Upstreams map[string]Upstream `json:"upstreams" validate:"dive" sync:"hot"`
	Tools     []Tool              `json:"tools" validate:"dive" sync:"hot"`
	Resources []Resource          `json:"resources" validate:"dive" sync:"hot"`
	Prompts   []Prompt            `json:"prompts" validate:"dive" sync:"hot"`
	// Rules are the batch exposure rules (policy). The downstream
	// descriptors they expose come from review records in the approval
	// database, which the gateway expands them from (ExpandFromStore).
	Rules []Rule `json:"rules" validate:"dive" sync:"hot"`
	// Path is the file the configuration was loaded from, for synchronization.
	Path string `json:"-" sync:"hot"`
}

// ConsoleOrigin returns ConsoleURL or falls back to PublicURL.
func (c Config) ConsoleOrigin() string {
	if c.ConsoleURL != "" {
		return c.ConsoleURL
	}
	return c.PublicURL
}

// ReviewURL derives the console review URL from ConsoleOrigin.
func (c Config) ReviewURL() string {
	if origin := c.ConsoleOrigin(); origin != "" {
		return strings.TrimRight(origin, "/") + "/ui/"
	}
	return ""
}

// OIDCResource derives the protected resource URL (/mcp) from PublicURL.
func (c Config) OIDCResource() string {
	if c.PublicURL != "" {
		return strings.TrimRight(c.PublicURL, "/") + "/mcp"
	}
	return ""
}

// OIDCRedirectURL derives the console SSO callback URL from ConsoleOrigin.
func (c Config) OIDCRedirectURL() string {
	if origin := c.ConsoleOrigin(); origin != "" {
		return strings.TrimRight(origin, "/") + "/ui/auth/callback"
	}
	return ""
}

// OAuthIssuer derives the OAuth 2.1 issuer origin from PublicURL.
func (c Config) OAuthIssuer() string { return strings.TrimRight(c.PublicURL, "/") }

// A2APublicURL derives the A2A public origin from PublicURL.
func (c Config) A2APublicURL() string { return strings.TrimRight(c.PublicURL, "/") }

// AuthorizationServer configures the built-in OAuth 2.1 server. MCP
// clients discover it from /mcp's protected resource metadata, register
// themselves (or present a Client ID Metadata Document), and send the user
// to the console to sign in (password or SSO, plus TOTP) and consent.
type AuthorizationServer struct {
	// AccessTokenSeconds (default 600) and RefreshTokenDays (default 30,
	// the lifetime of one authorization; refresh tokens rotate within it).
	AccessTokenSeconds int `json:"accessTokenSeconds" validate:"min=0,max=3600"`
	RefreshTokenDays   int `json:"refreshTokenDays" validate:"min=0,max=90"`
	// RedirectURIs are the exact non-loopback redirect URIs clients may use
	// (https callbacks of hosted clients, private-use schemes of desktop
	// apps); loopback http redirects are always allowed (RFC 8252).
	RedirectURIs []string `json:"redirectUris" validate:"max=64,dive,required,max=512"`
	// MaxClients caps registered clients (default 1000); idle ones without
	// a live authorization are removed after ClientIdleDays (default 30).
	MaxClients     int `json:"maxClients" validate:"min=0,max=100000"`
	ClientIdleDays int `json:"clientIdleDays" validate:"min=0,max=365"`
	// ClientMetadataDocuments accepts https client_id URLs whose metadata
	// document is fetched (never from internal addresses).
	ClientMetadataDocuments bool `json:"clientMetadataDocuments"`
}

type Metrics struct {
	Listen string       `json:"listen" validate:"required,hostname_port"`
	Token  SecretString `json:"token"`
}

type OIDC struct {
	Issuer       string `json:"issuer" validate:"required,url"`
	Audience     string `json:"audience" validate:"required"`
	JWKSURL      string `json:"jwksUrl" validate:"required,url"`
	SubjectClaim string `json:"subjectClaim"`
	AgentClaim   string `json:"agentClaim"`
	// GroupsClaim (default "groups") lists the caller's IdP groups or roles;
	// it may be a dotted path into nested claims, such as
	// realm_access.roles. Groups grants roles, environments and
	// namespaces per group name; grants of several matching groups are
	// merged, and a token that matches no group is refused.
	GroupsClaim string                `json:"groupsClaim"`
	Groups      map[string]GroupGrant `json:"groups" validate:"required,min=1,dive"`
	// UI enables SSO for the `serve --ui` console.
	UI *ConsoleSSO `json:"ui"`
}

// ConsoleSSO is a backend-for-frontend Authorization Code + PKCE login.
// Access tokens must be JWTs for the OIDC audience; the console session
// itself is airlock's own (derived from secretKey) and needs TOTP as well.
type ConsoleSSO struct {
	ClientID     string       `json:"clientId" validate:"required"`
	ClientSecret SecretString `json:"clientSecret"`
	Scopes       []string     `json:"scopes" validate:"dive,required,max=128"`
}

// GroupGrant is what membership of one IdP group grants.
type GroupGrant struct {
	SystemRoles  []string `json:"systemRoles" validate:"dive,required"`
	Roles        []string `json:"roles" validate:"dive,required"`
	Environments []string `json:"environments" validate:"dive,required"`
	// Scopes limits scoped tools per dimension (e.g. "namespace", "database"); "*" means all.
	Scopes map[string][]string `json:"scopes" validate:"dive,dive,required"`
}

// TLS is the client TLS Airlock uses towards https MCP servers. Every https
// upstream that sets none of caFile/certFile/keyFile takes these: caFile
// verifies the server, certFile/keyFile present a client certificate (mTLS).
// On top-level tls, hosts optionally restricts which HTTPS upstream hostnames
// inherit this block (exact match or leading "*.suffix", case-insensitive;
// empty means all HTTPS upstreams). Omitted, https upstreams use the system
// roots and no client certificate; http and stdio upstreams are unaffected.
// caFile is also the default CA of storage.redis with tls: true. Airlock
// itself listens in plaintext: a reverse proxy (Caddy, an Ingress) terminates
// HTTPS.
type TLS struct {
	CAFile   string   `json:"caFile"`
	CertFile string   `json:"certFile" validate:"required_with=KeyFile"`
	KeyFile  string   `json:"keyFile" validate:"required_with=CertFile"`
	Hosts    []string `json:"hosts,omitempty" validate:"max=64,dive,required,max=253"`
}

// Policy configures layered OPA policy sources beyond the embedded platform layers.
type Policy struct {
	Directory     string `json:"directory"`
	BundleURL     string `json:"bundleUrl" validate:"omitempty,url,startswith=https://"`
	PublicKeyFile string `json:"publicKeyFile"`
	// MLDSAPublicKeyFile requires a detached ML-DSA-65 signature as well.
	MLDSAPublicKeyFile string `json:"mldsaPublicKeyFile"`
	PollSeconds        int    `json:"pollSeconds" validate:"min=0,max=86400"`
	ShadowDir          string `json:"shadowDirectory"`
}

// Storage modes are inferred from the configured blocks:
//   - Memory: true -> in-memory development store
//   - Postgres != nil -> PostgreSQL + Redis (HA multi-replica)
//   - otherwise -> local SQLite file
type Storage struct {
	Memory bool `json:"memory"`
	// Path is the SQLite file (local; default under $XDG_STATE_HOME).
	Path     string    `json:"path"`
	Postgres *Postgres `json:"postgres"`
	Redis    *Redis    `json:"redis"`
}

// IsMemory reports whether storage is ephemeral in-memory (dev only).
func (s Storage) IsMemory() bool { return s.Memory }

// IsPostgres reports whether storage uses PostgreSQL + Redis.
func (s Storage) IsPostgres() bool { return !s.Memory && s.Postgres != nil }

// IsSQLite reports whether storage uses local SQLite.
func (s Storage) IsSQLite() bool { return !s.Memory && s.Postgres == nil }

// Durable reports whether records survive a restart (not memory).
func (s Storage) Durable() bool { return !s.Memory }

// StorageMode names returned by Storage.ModeName.
const (
	StorageModeMemory   = "memory"
	StorageModePostgres = "postgres"
	StorageModeSQLite   = "sqlite"
)

// ModeName returns StorageModeMemory, StorageModePostgres, or StorageModeSQLite.
func (s Storage) ModeName() string {
	switch {
	case s.Memory:
		return StorageModeMemory
	case s.Postgres != nil:
		return StorageModePostgres
	default:
		return StorageModeSQLite
	}
}

type Postgres struct {
	DSN SecretString `json:"dsn"`
	// Password, when set, replaces any password in the DSN, so a generated
	// secret never has to be escaped into a connection URL.
	Password SecretString `json:"password"`
	// Pool overrides the connection pool defaults (25 open, 5 idle,
	// 30-minute lifetime, 5-minute idle time).
	MaxOpenConns       int `json:"maxOpenConns" validate:"min=0,max=1000"`
	MaxIdleConns       int `json:"maxIdleConns" validate:"min=0,max=1000"`
	ConnMaxLifetimeSec int `json:"connMaxLifetimeSeconds" validate:"min=0,max=86400"`
	ConnMaxIdleSec     int `json:"connMaxIdleSeconds" validate:"min=0,max=86400"`
}

type Approval struct {
	ReconcileSeconds int      `json:"reconcileSeconds" validate:"min=0,max=3600"`
	Notify           []Notify `json:"notify" validate:"dive"`
	// Lark posts approval cards to Feishu/Lark and takes clicks over the
	// app's WebSocket connection (no inbound port).
	Lark *Lark `json:"lark"`
	// JITMaxSeconds caps access windows (default 14400, at most 86400).
	JITMaxSeconds int `json:"jitMaxSeconds" validate:"omitempty,min=60,max=86400"`
	// AutoExecute runs a plan in the background as soon as it is approved;
	// the agent polls gateway.plan_status instead of calling execute_plan.
	AutoExecute bool `json:"autoExecute"`
	// AlwaysReviewSubjects require individual review for writes and cannot use JIT.
	AlwaysReviewSubjects []string `json:"alwaysReviewSubjects" validate:"omitempty,unique,dive,required"`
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
	Type   string       `json:"type" validate:"oneof=slack lark feishu telegram dingtalk wecom webhook"`
	URL    SecretString `json:"url"`
	ChatID string       `json:"chatId,omitempty"`
	// Events this channel receives (default approval_requested, break_glass).
	Events []string `json:"events" validate:"dive,oneof=approval_requested break_glass approved rejected expired succeeded failed unknown"`
	// Secret is the signing secret (HMAC for webhook, bot signature for
	// lark/feishu/dingtalk) or the bot token for telegram.
	Secret SecretString `json:"secret"`
}

type Redis struct {
	Address  string       `json:"address" validate:"required,hostname_port"`
	Password SecretString `json:"password"`
	DB       int          `json:"db" validate:"min=0,max=15"`
	// TLS non-nil enables TLS; an empty object inherits top-level tls.caFile.
	TLS *TLS `json:"tls"`
}

// Limits are cluster-wide rate limits per second; zero disables a dimension.
// MaxCallsPerSession, RepeatFailureLimit and LoopGuard stop agents stuck in a loop.
type Limits struct {
	PerPrincipal       int  `json:"perPrincipal" validate:"min=0"`
	Global             int  `json:"global" validate:"min=0"`
	MaxCallsPerSession int  `json:"maxCallsPerSession" validate:"min=0"`
	RepeatFailureLimit int  `json:"repeatFailureLimit" validate:"min=0,max=100"`
	LoopGuard          bool `json:"loopGuard"`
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
	Replace string `json:"replace,omitempty" validate:"max=256"`
}

type Secrets struct {
	Vault *Vault `json:"vault"`
	// Static maps a secret reference to the environment variable holding it.
	Env map[string]string `json:"env"`
	// Exec maps a secret reference to a credential helper command that prints {"value": ..., "expires": ...}.
	Exec map[string][]string `json:"exec"`
	// OAuth maps a secret reference (oauth:<name>) to a token endpoint that
	// mints a downstream-scoped token: RFC 8693 token exchange when
	// subjectTokenFile is set, else the client-credentials grant.
	OAuth map[string]OAuthCredential `json:"oauth" validate:"dive"`
}

type OAuthCredential struct {
	TokenURL     string       `json:"tokenUrl" validate:"required,url"`
	ClientID     string       `json:"clientId"`
	ClientSecret SecretString `json:"clientSecret"`
	// SubjectTokenFile is the gateway's workload token, re-read on every
	// exchange (a projected service-account token, say).
	SubjectTokenFile string   `json:"subjectTokenFile"`
	SubjectTokenType string   `json:"subjectTokenType"`
	Audience         string   `json:"audience"`
	Resource         string   `json:"resource"`
	Scope            []string `json:"scope"`
	TLS              *TLS     `json:"tls"`
}

type Vault struct {
	Address string       `json:"address" validate:"required,url"`
	Token   SecretString `json:"token"`
	TLS     *TLS         `json:"tls"`
}

type Audit struct {
	// File is a JSONL audit log; Stderr also writes events to stderr.
	File   string `json:"file"`
	Stderr bool   `json:"stderr"`
	// Failure is what a failed audit write does to the call: block or warn.
	Failure       string `json:"failure" validate:"oneof=block warn"`
	HashChain     bool   `json:"hashChain"`
	ForensicsFile string `json:"forensicsFile"`
	// ForensicsPublicKeyFile holds the base64 HPKE public key that seals
	// forensic records; the private key stays offline.
	ForensicsPublicKeyFile string      `json:"forensicsPublicKeyFile"`
	ClickHouse             *ClickHouse `json:"clickhouse"`
	Syslog                 string      `json:"syslog"`
	// FlightRecorder snapshots the execution trace of slow or failed calls.
	FlightRecorder *FlightRecorder `json:"flightRecorder"`
	// RetentionDays is how long events stay in the approval database for
	// console search (0: 90 days).
	RetentionDays int `json:"retentionDays" validate:"min=0"`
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

// Upstream is one downstream MCP server, reached over container stdio, Streamable HTTP or OpenAPI.
type Upstream struct {
	TLS       *TLS       `json:"tls" validate:"excluded_if=Transport stdio"`
	Timeout   int        `json:"timeoutSeconds" validate:"min=0,max=300,excluded_if=Transport stdio"`
	Transport string     `json:"transport" validate:"oneof=stdio http openapi"`
	Endpoint  string     `json:"endpoint" validate:"required_unless=Transport stdio,excluded_if=Transport stdio"`
	SecretRef string     `json:"secretRef" validate:"excluded_if=Transport stdio"`
	Header    string     `json:"header" validate:"excluded_if=Transport stdio"`
	Container *Container `json:"container" validate:"required_if=Transport stdio,excluded_unless=Transport stdio"`
	// OpenAPI serves declared REST operations as tools (transport openapi;
	// endpoint is the API's base URL).
	OpenAPI *OpenAPI `json:"openapi" validate:"required_if=Transport openapi,excluded_unless=Transport openapi"`
	// In-flight call slots, pin re-check interval (negative
	// checks every call) and the largest HTTP response accepted.
	MaxConcurrency     int             `json:"maxConcurrency" validate:"min=0,max=4096"`
	SchemaCheckSeconds int             `json:"schemaCheckSeconds" validate:"min=-1,max=86400"`
	MaxDownstreamBytes int64           `json:"maxDownstreamBytes" validate:"min=0"`
	CircuitBreaker *CircuitBreaker `json:"circuitBreaker"`
	// AllowPrivateNetwork permits loopback and private addresses for HTTP
	// upstreams; link-local and cloud metadata addresses are always refused.
	AllowPrivateNetwork bool `json:"allowPrivateNetwork,omitempty"`
	// Runtime metadata injected by DB overlay (never set in YAML).
	Source        string `json:"-"` // "yaml" | "db"
	SecretVersion int64  `json:"-"`
	PinnedDigest  string `json:"-"`
}

// Runtime configures the decoupled airlock runner execution plane for
// container-managed MCP upstreams.
type Runtime struct {
	Endpoint string       `json:"endpoint" env:"AIRLOCK_RUNNER_ENDPOINT" validate:"required,url"`
	Token    SecretString `json:"token" env:"AIRLOCK_RUNNER_TOKEN"`
	TLS      *TLS         `json:"tls"`
}

// ContainerSecret injects a resolved secret into a container as an environment
// variable, a read-only file, or both (file + env var holding the file path).
type ContainerSecret struct {
	Env  string `json:"env,omitempty"`
	File string `json:"file,omitempty"`
	Ref  string `json:"ref" validate:"required"`
}

// Container configures a runner-managed container MCP server.
type Container struct {
	Image       string            `json:"image" validate:"required,max=512"`
	Args        []string          `json:"args" validate:"max=64,dive,max=1024"`
	Network     string            `json:"network" validate:"omitempty,oneof=none isolated host"`
	EgressAllow []string          `json:"egressAllow,omitempty" validate:"max=32,dive,max=64"`
	MemoryMB    int               `json:"memoryMb" validate:"min=0,max=8192"`
	CPUs        float64           `json:"cpus" validate:"min=0,max=16"`
	PidsLimit   int               `json:"pidsLimit" validate:"min=0,max=4096"`
	Port        int               `json:"port" validate:"min=0,max=65535"`
	Path        string            `json:"path" validate:"max=256"`
	Env         map[string]string `json:"env" validate:"max=64"`
	SecretEnv   map[string]string `json:"secretEnv,omitempty" validate:"max=32"`
	Secrets     []ContainerSecret `json:"secrets,omitempty" validate:"max=32,dive"`
}

// CircuitBreaker fails calls to an unhealthy backend fast. Defaults:
// 5 consecutive failures, 30 s open, 1 half-open trial; failureThreshold -1 disables it.
type CircuitBreaker struct {
	FailureThreshold int `json:"failureThreshold" validate:"min=-1,max=1000"`
	OpenSeconds      int `json:"openSeconds" validate:"min=0,max=3600"`
	HalfOpenMaxCalls int `json:"halfOpenMaxCalls" validate:"min=0,max=100"`
}

// OpenAPI exposes operations of an OpenAPI 3 document as virtual MCP tools.
// Operations not listed are never served.
type OpenAPI struct {
	// SpecFile is the local document (YAML or JSON), relative to the config.
	SpecFile string `json:"specFile"`
	// SpecData is inline OpenAPI document bytes injected by DB overlay.
	SpecData []byte `json:"-"`
	// SHA256 pins the document; airlock check warns when it is missing.
	SHA256 string `json:"sha256" validate:"omitempty,len=64,hexadecimal"`
	// AllowPrivateNetwork permits loopback and private addresses; link-local
	// and cloud metadata addresses are always refused.
	AllowPrivateNetwork bool               `json:"allowPrivateNetwork"`
	Operations          []OpenAPIOperation `json:"operations" validate:"required,min=1,max=512,dive"`
}

// OpenAPIOperation is one exposed operation.
type OpenAPIOperation struct {
	// ID is an operationId or "METHOD /path".
	ID string `json:"id" validate:"required,max=512"`
	// Name is the tool name (default the operationId).
	Name string `json:"name" validate:"omitempty,max=64"`
	// ReadOnly marks a GET or HEAD operation safe to serve as a read; the
	// gateway refuses read calls to any other operation.
	ReadOnly bool `json:"readOnly"`
}

// ToolSpec is what an explicit tool and an exposure rule both configure:
// who may call, how the call is limited, shaped, previewed and checked.
// Rules copy it unchanged onto every tool they expand to.
type ToolSpec struct {
	Aliases     []string          `json:"aliases"`
	Keywords    []string          `json:"keywords"`
	ContextArgs map[string]string `json:"contextArgs"`
	Approval    bool              `json:"approval"`
	// Scope names a resource dimension (e.g. "namespace", "database") whose
	// target is checked against the caller's allowedScopes[scope]; "upstream",
	// the default, leaves resource limits to the downstream credential.
	Scope string `json:"scope" validate:"omitempty,max=64"`
	// ScopeArg is the tool argument holding the scope target (defaults to Scope).
	ScopeArg    string `json:"scopeArg" validate:"omitempty,max=64"`
	Timeout     int    `json:"timeoutSeconds" validate:"min=0,max=300"`
	Retries     int      `json:"retries" validate:"min=0,max=3"`
	Concurrency int      `json:"concurrency" validate:"min=0,max=128"`
	Rate        int      `json:"ratePerSecond" validate:"min=0,max=1000"`
	MaxBytes    int      `json:"maxBytes" validate:"min=0,max=1048576"`
	MaxLines    int      `json:"maxLines" validate:"min=0,max=10000"`
	// CacheSeconds reuses a read tool's identical result for this long
	// (same caller, credential and arguments); 0 only merges in-flight calls.
	CacheSeconds int        `json:"cacheSeconds" validate:"min=0,max=300"`
	MaxTokens    int        `json:"maxTokens" validate:"min=0,max=1000000"`
	RedactFields []string   `json:"redactFields"`
	Canonical    *Canonical `json:"canonical"`
	// SecretRef is leased per call and sent to an HTTP MCP backend, so one
	// downstream can serve a read rule with a read-only token and a write
	// rule with a write token.
	SecretRef string `json:"secretRef"`
	// MCP write tools: preview with dryRunTool (default: the tool itself)
	// plus dryRunArgs; statusTool reports how an execution ended.
	DryRunTool string         `json:"dryRunTool"`
	DryRunArgs map[string]any `json:"dryRunArgs"`
	StatusTool string         `json:"statusTool"`
	// ParamLocks pin argument values: the exposed schema marks them const,
	// and calls that pass another value are rejected before canonicalization
	// and policy see them.
	ParamLocks map[string]any `json:"paramLocks"`
}

// Tool exposes one downstream tool under a chosen name.
type Tool struct {
	Name         string         `json:"name" validate:"required"`
	Description  string         `json:"description" validate:"required"`
	Upstream     string         `json:"upstream" validate:"required"`
	Tool         string         `json:"tool" validate:"required"`
	Access       string         `json:"access" validate:"omitempty,oneof=deny read write destructive"`
	Impact       string         `json:"impact" validate:"required_if=Access write"`
	SchemaSHA256 string         `json:"schemaSha256" validate:"omitempty,len=64,hexadecimal"`
	InputSchema  map[string]any `json:"inputSchema" validate:"required"`
	ToolSpec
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
	// ReadOnlyCommands extends the strict Redis read-only whitelist (for
	// example module read commands such as "JSON.GET"); everything not
	// listed counts as a write.
	ReadOnlyCommands []string `json:"readOnlyCommands" validate:"dive,required,max=64"`
	AssetArg         string   `json:"assetArg"`
	NamespaceArg     string   `json:"namespaceArg"`
	NameArg          string   `json:"nameArg"`
	Group            string   `json:"group"`
	Version          string   `json:"version"`
	Resource         string   `json:"resource" validate:"required_if=Kind k8s"`
	Verb             string   `json:"verb" validate:"required_if=Kind k8s"`
}

// Resource exposes downstream MCP resources whose URIs match an allow-list.
type Resource struct {
	Name        string   `json:"name" validate:"required"`
	Description string   `json:"description" validate:"required"`
	Upstream    string   `json:"upstream" validate:"required"`
	URITemplate string   `json:"uriTemplate" validate:"required"`
	Allow       []string `json:"allow" validate:"required,min=1"`
	MaxBytes    int      `json:"maxBytes" validate:"min=0,max=1048576"`
}

// Prompt exposes one downstream MCP prompt.
type Prompt struct {
	Name        string `json:"name" validate:"required"`
	Description string `json:"description" validate:"required"`
	Upstream    string `json:"upstream" validate:"required"`
	Prompt      string `json:"prompt" validate:"required"`
}
