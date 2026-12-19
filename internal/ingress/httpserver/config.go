package httpserver

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/time/rate"
)

// Planes name who a credential chain authenticates, for challenges, logs
// and rate limits.
const (
	PlaneAgent    = "agent"
	PlaneReviewer = "reviewer"
	PlaneObserve  = "observe"
	PlaneAdmin    = "admin"
	PlaneRequest  = "requester"
)

// SessionHeader lets a client keep one pseudonym session across stateless
// HTTP requests. It is scoped to the authenticated subject, so a client can
// never join another principal's session.
const SessionHeader = protocol.HeaderSession

// PrincipalKey carries the authenticated principal in auth.TokenInfo.Extra.
const PrincipalKey = "airlock.principal"

// CookieAuth authenticates a browser session cookie on non-agent planes.
type CookieAuth interface {
	PrincipalFromCookie(ctx context.Context, r *http.Request) (broker.Principal, error)
}

// TOTPChecker verifies a user's 6-digit TOTP code.
type TOTPChecker interface {
	Verify(ctx context.Context, username, code string) error
}

// DataPlaneConfig configures the agent-facing endpoints (/mcp, A2A, LLM, OAuth public).
type DataPlaneConfig struct {
	MCPSessions     broker.MCPSessionStore
	Agent           broker.AuthN
	Server          *mcp.Server
	Ready           func(context.Context) error
	Resource        *ProtectedResource
	A2A             http.Handler
	LLM             http.Handler
	PinA2A, PinLLM  func(context.Context) (context.Context, bool)
	OAuth           iam.OAuthServer
	OAuthConsoleURL string
}

// AdminPlaneConfig configures the management listener and route mounting.
type AdminPlaneConfig struct {
	Listen     string
	OnShutdown func()
	Mount      func(engine *gin.Engine, rt *Runtime)
}

// ConsoleConfig configures the embedded management console (/ui).
type ConsoleConfig struct {
	UI         bool
	CookieAuth CookieAuth
	Mount      func(engine *gin.Engine, rt *Runtime)
}

// SharedInfraConfig configures cross-plane audit, logging, rate limits and proxies.
type SharedInfraConfig struct {
	Audit          broker.AuditSink
	Logger         *slog.Logger
	Limits         RateLimits
	SharedLimits   broker.Counter
	TrustedProxies []string
}

// Server serves Streamable HTTP for agents (the data plane) and the headless
// review, JIT, admin and console routes (the management plane), on one port
// or, with Admin.Listen, on two.
type Server struct {
	Data    DataPlaneConfig
	Admin   AdminPlaneConfig
	Console ConsoleConfig
	Shared  SharedInfraConfig
}

// RateLimits are per-principal request rates by plane. Review covers the
// reviewer and requester planes (/approvals, /grants, /access, /account).
type RateLimits struct {
	Review, Admin rate.Limit
}

// WithDefaults fills zero rates. A console page load fans out to several
// endpoints at once (lists, options, status polling), so the defaults and
// the burst allow a few seconds' worth.
func (l RateLimits) WithDefaults() RateLimits {
	if l.Review <= 0 {
		l.Review = 100
	}
	if l.Admin <= 0 {
		l.Admin = 100
	}
	return l
}

// ProtectedResource is the RFC 9728 metadata of the /mcp endpoint.
type ProtectedResource struct {
	// Resource is the canonical URL of /mcp as clients reach it, such as
	// https://airlock.example/mcp; tokens must carry it as audience.
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	Scopes               []string `json:"scopes_supported,omitempty"`
	BearerMethods        []string `json:"bearer_methods_supported"`
	ResourceName         string   `json:"resource_name,omitempty"`
}

const wellKnownResource = "/.well-known/oauth-protected-resource"

// MetadataPath is where the metadata for resource is served: the
// well-known prefix followed by the resource's path (RFC 9728 section 3.1).
func (p *ProtectedResource) MetadataPath() string {
	u, err := url.Parse(p.Resource)
	if err != nil {
		return wellKnownResource
	}
	return wellKnownResource + strings.TrimRight(u.Path, "/")
}

// MetadataURL is the absolute URL clients fetch, sent in WWW-Authenticate.
func (p *ProtectedResource) MetadataURL() string {
	u, err := url.Parse(p.Resource)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host + p.MetadataPath()
}
