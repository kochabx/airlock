// Package oauth is airlock's built-in OAuth 2.1 authorization server for
// MCP clients (Claude, Cursor and the like). It follows the MCP
// authorization specification: protected resource metadata (RFC 9728) and
// authorization server metadata (RFC 8414), dynamic client registration
// (RFC 7591) and Client ID Metadata Documents for public clients, the
// authorization code flow with PKCE S256 only, resource indicators
// (RFC 8707), refresh token rotation with replay detection, and token
// revocation (RFC 7009).
//
// Sign-in and consent reuse the console: a user authorizes a client with
// the same password or SSO plus TOTP session, so OAuth never weakens the
// console's two factors. Access tokens act as the user's account and stop
// working the moment the account is disabled or its generation changes
// (password change, TOTP reset), or the authorization is revoked.
//
// The package depends only on broker and the standard library.
package oauth

import (
	"context"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"golang.org/x/sync/singleflight"
)

// Defaults and limits.
const (
	DefaultAccessTTL   = 10 * time.Minute
	DefaultRefreshTTL  = 30 * 24 * time.Hour
	DefaultMaxClients  = 1000
	DefaultClientIdle  = 30 * 24 * time.Hour
	codeTTL            = time.Minute
	cimdFresh          = time.Hour
	cimdStale          = 24 * time.Hour
	pruneEvery         = 10 * time.Minute
	maxRedirectURIs    = 8
	maxRedirectURILen  = 512
	maxClientNameRunes = 128
	// Scope is the only scope: access to the MCP endpoint as the user.
	Scope = "mcp"
)

var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// Config is the server's configuration.
type Config struct {
	// Issuer is the public origin (https://airlock.example); the MCP
	// resource is Issuer + "/mcp".
	Issuer string
	// ConsoleURL is the origin serving /ui (default Issuer); it differs
	// when the management plane has its own listener.
	ConsoleURL string
	// Key signs access tokens (HMAC-SHA256, at least 32 bytes).
	Key        []byte
	AccessTTL  time.Duration
	RefreshTTL time.Duration
	// RedirectURIs are the exact non-loopback redirect URIs clients may
	// register; loopback http URIs (RFC 8252) are always allowed.
	RedirectURIs []string
	MaxClients   int
	ClientIdle   time.Duration
	// ClientMetadataDocuments accepts https client_id URLs (CIMD).
	ClientMetadataDocuments bool
}

// Users reads accounts (the console's user directory).
type Users interface {
	Get(ctx context.Context, username string) (iam.Account, error)
}

// Server is the authorization server.
type Server struct {
	Config
	Store iam.OAuthStore
	Users Users
	Audit broker.AuditSink
	// Fetch reads a Client ID Metadata Document; the caller supplies an
	// SSRF-guarded client. nil disables CIMD.
	Fetch  func(ctx context.Context, url string) ([]byte, error)
	Now    func() time.Time
	Logger *slog.Logger

	pruned atomic.Int64
	// documents runs one metadata fetch per client_id at a time.
	documents singleflight.Group
}

// Protocol types live in broker so transports can use them.
type (
	Error            = iam.OAuthError
	RegisterRequest  = iam.OAuthRegisterRequest
	RegisterResponse = iam.OAuthRegisterResponse
	AuthorizeRequest = iam.OAuthAuthorizeRequest
	Consent          = iam.OAuthConsent
	TokenRequest     = iam.OAuthTokenRequest
	TokenResponse    = iam.OAuthTokenResponse
)

var _ iam.OAuthServer = (*Server)(nil)

func oauthError(status int, code, description string) *Error {
	return &Error{Code: code, Description: description, Status: status}
}

func invalidRequest(description string) *Error {
	return oauthError(http.StatusBadRequest, "invalid_request", description)
}

func invalidGrant(description string) *Error {
	return oauthError(http.StatusBadRequest, "invalid_grant", description)
}

var errServer = oauthError(http.StatusInternalServerError, "server_error", "the authorization server failed")

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

// Resource is the protected MCP endpoint.
func (s *Server) Resource() string { return strings.TrimRight(s.Issuer, "/") + "/mcp" }

func (s *Server) accessTTL() time.Duration  { return or(s.AccessTTL, DefaultAccessTTL) }
func (s *Server) refreshTTL() time.Duration { return or(s.RefreshTTL, DefaultRefreshTTL) }

func or(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// Metadata is the RFC 8414 authorization server metadata.
func (s *Server) Metadata() map[string]any {
	base := strings.TrimRight(s.Issuer, "/")
	return map[string]any{
		"issuer":                                         base,
		"authorization_endpoint":                         base + "/oauth/authorize",
		"token_endpoint":                                 base + "/oauth/token",
		"registration_endpoint":                          base + "/oauth/register",
		"revocation_endpoint":                            base + "/oauth/revoke",
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"revocation_endpoint_auth_methods_supported":     []string{"none"},
		"scopes_supported":                               []string{Scope},
		"authorization_response_iss_parameter_supported": true,
		"client_id_metadata_document_supported":          s.ClientMetadataDocuments && s.Fetch != nil,
	}
}

// audit records one OAuth event. Issuing anything fails closed on an audit
// failure; refusals are best effort.
func (s *Server) audit(ctx context.Context, subject, action, client string, decision broker.DecisionKind, result, reason string) error {
	if s.Audit == nil {
		return nil
	}
	err := s.Audit.Write(ctx, broker.AuditEvent{
		Time: s.now().UTC(), TraceID: newID(), Principal: subject, Agent: "oauth:" + agentName(client),
		Tool: "oauth_" + action, Decision: string(decision), Result: result, Reason: reason,
	})
	if err != nil {
		s.logger().Error("oauth audit failed", "action", action, "error", err)
	}
	return err
}

func newID() string { return secret("")[:32] }

// agentName keeps a client identifier short and printable for audit records.
func agentName(client string) string {
	var b strings.Builder
	for _, r := range client {
		if b.Len() >= 64 {
			break
		}
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}
