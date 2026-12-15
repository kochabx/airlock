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
	"crypto/subtle"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/kochabx/airlock/internal/broker"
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
	Get(ctx context.Context, username string) (broker.Account, error)
}

// Server is the authorization server.
type Server struct {
	Config
	Store broker.OAuthStore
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
	Error            = broker.OAuthError
	RegisterRequest  = broker.OAuthRegisterRequest
	RegisterResponse = broker.OAuthRegisterResponse
	AuthorizeRequest = broker.OAuthAuthorizeRequest
	Consent          = broker.OAuthConsent
	TokenRequest     = broker.OAuthTokenRequest
	TokenResponse    = broker.OAuthTokenResponse
)

var _ broker.OAuthServer = (*Server)(nil)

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

// ---- Registration (RFC 7591) ----

func invalidMetadata(description string) *Error {
	return oauthError(http.StatusBadRequest, "invalid_client_metadata", description)
}

// Register records a public client.
func (s *Server) Register(ctx context.Context, req RegisterRequest) (RegisterResponse, error) {
	now := s.now()
	if m := req.TokenEndpointAuthMethod; m != "" && m != "none" {
		return RegisterResponse{}, invalidMetadata("only public clients (token_endpoint_auth_method none) can register")
	}
	for _, g := range req.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			return RegisterResponse{}, invalidMetadata("unsupported grant type " + g)
		}
	}
	for _, r := range req.ResponseTypes {
		if r != "code" {
			return RegisterResponse{}, invalidMetadata("unsupported response type " + r)
		}
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > maxRedirectURIs {
		return RegisterResponse{}, oauthError(http.StatusBadRequest, "invalid_redirect_uri",
			fmt.Sprintf("register between 1 and %d redirect URIs", maxRedirectURIs))
	}
	for _, uri := range req.RedirectURIs {
		if !s.redirectAllowed(uri, "") {
			return RegisterResponse{}, oauthError(http.StatusBadRequest, "invalid_redirect_uri",
				"redirect URIs must be loopback http (RFC 8252) or one the administrator allowed: "+uri)
		}
	}
	count, err := s.Store.CountClients(ctx)
	if err != nil {
		return RegisterResponse{}, errServer
	}
	if count >= s.maxClients() {
		_ = s.audit(ctx, "", "register", "", broker.DecisionDeny, "denied", "client_limit")
		return RegisterResponse{}, oauthError(http.StatusServiceUnavailable, "temporarily_unavailable", "client registration limit reached")
	}
	client := broker.OAuthClient{
		ID: "alc_" + newID(), Kind: broker.OAuthClientDCR, Name: clientName(req.ClientName),
		RedirectURIs: slices.Clone(req.RedirectURIs), Created: now, LastUsed: now,
	}
	if err := s.audit(ctx, "", "register", client.ID, broker.DecisionAllow, "registered", client.Name); err != nil {
		return RegisterResponse{}, errServer
	}
	if err := s.Store.SaveClient(ctx, client); err != nil {
		return RegisterResponse{}, errServer
	}
	return RegisterResponse{
		ClientID: client.ID, ClientIDIssuedAt: now.Unix(), ClientName: client.Name, RedirectURIs: client.RedirectURIs,
		GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"}, TokenEndpointAuthMethod: "none",
	}, nil
}

// PruneEvery is how often the gateway's background sweep calls Prune.
const PruneEvery = pruneEvery

// Prune deletes idle clients (registered and metadata-document ones) and
// expired records. The gateway runs it on a timer, off the request path.
func (s *Server) Prune(ctx context.Context) {
	now := s.now()
	last := s.pruned.Load()
	if now.UnixNano()-last < int64(pruneEvery)/2 || !s.pruned.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	if n, err := s.Store.PruneClients(ctx, now.Add(-or(s.ClientIdle, DefaultClientIdle)), now); err != nil {
		s.logger().Warn("oauth prune failed", "error", err)
	} else if n > 0 {
		s.logger().Info("removed idle oauth clients", "count", n)
	}
}

// cimdFetchTimeout bounds one metadata document fetch.
const cimdFetchTimeout = 10 * time.Second

func (s *Server) maxClients() int {
	if s.MaxClients > 0 {
		return s.MaxClients
	}
	return DefaultMaxClients
}

func clientName(name string) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.TrimSpace(name) {
		if n >= maxClientNameRunes {
			break
		}
		if unicode.IsPrint(r) {
			b.WriteRune(r)
			n++
		}
	}
	if b.Len() == 0 {
		return "unnamed client"
	}
	return b.String()
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// redirectAllowed: loopback http (any port), an administrator-listed URI,
// or for a metadata document an https URI on the document's own host.
func (s *Server) redirectAllowed(raw, documentHost string) bool {
	if len(raw) > maxRedirectURILen {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Fragment != "" || u.User != nil {
		return false
	}
	switch {
	case slices.Contains(s.RedirectURIs, raw):
		return true
	case u.Scheme == "http" && loopback(u.Hostname()):
		return true
	case documentHost != "" && u.Scheme == "https" && strings.EqualFold(u.Hostname(), documentHost):
		return true
	}
	return false
}

// redirectMatches compares a requested redirect URI with a registered one:
// exactly, except that a loopback URI may use any port (RFC 8252 7.3).
func redirectMatches(registered, requested string) bool {
	if registered == requested {
		return true
	}
	a, errA := url.Parse(registered)
	b, errB := url.Parse(requested)
	if errA != nil || errB != nil || a.Scheme != "http" || !loopback(a.Hostname()) {
		return false
	}
	return b.Scheme == "http" && a.Hostname() == b.Hostname() && a.Path == b.Path && a.RawQuery == b.RawQuery && b.Fragment == ""
}

// ---- Clients ----

// cimdDocument is a Client ID Metadata Document.
type cimdDocument struct {
	ClientID     string   `json:"client_id"`
	ClientName   string   `json:"client_name"`
	RedirectURIs []string `json:"redirect_uris"`
}

// client resolves a client ID: a registered client, or an https URL whose
// metadata document is fetched (and cached) when CIMD is enabled.
func (s *Server) client(ctx context.Context, id string) (broker.OAuthClient, error) {
	if !strings.HasPrefix(id, "https://") {
		return s.Store.Client(ctx, id)
	}
	if !s.ClientMetadataDocuments || s.Fetch == nil {
		return broker.OAuthClient{}, broker.ErrOAuthNotFound
	}
	now := s.now()
	cached, err := s.Store.Client(ctx, id)
	if err == nil && now.Sub(cached.Fetched) < cimdFresh {
		return cached, nil
	}
	if errors.Is(err, broker.ErrOAuthNotFound) {
		// A new document client takes a slot like a registration does, so
		// unauthenticated authorize requests cannot fill the table.
		count, cerr := s.Store.CountClients(ctx)
		if cerr != nil {
			return broker.OAuthClient{}, cerr
		}
		if count >= s.maxClients() {
			_ = s.audit(ctx, "", "register", "", broker.DecisionDeny, "denied", "client_limit")
			return broker.OAuthClient{}, broker.ErrOAuthNotFound
		}
	}
	// Concurrent requests for one client_id share a single fetch, which
	// does not die with the request that started it.
	v, fetchErr, _ := s.documents.Do(id, func() (any, error) {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cimdFetchTimeout)
		defer cancel()
		return s.fetchDocument(fctx, id, now)
	})
	if fetchErr == nil {
		fresh := v.(broker.OAuthClient)
		if !cached.Created.IsZero() {
			fresh.Created = cached.Created
		}
		if err := s.Store.SaveClient(ctx, fresh); err != nil {
			return broker.OAuthClient{}, err
		}
		return fresh, nil
	}
	s.logger().Warn("client metadata document unavailable", "client", agentName(id), "error", fetchErr)
	if err == nil && now.Sub(cached.Fetched) < cimdStale {
		return cached, nil
	}
	return broker.OAuthClient{}, broker.ErrOAuthNotFound
}

func (s *Server) fetchDocument(ctx context.Context, id string, now time.Time) (broker.OAuthClient, error) {
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Path == "" || u.Path == "/" {
		return broker.OAuthClient{}, errors.New("client_id is not a metadata document URL")
	}
	raw, err := s.Fetch(ctx, id)
	if err != nil {
		return broker.OAuthClient{}, err
	}
	var doc cimdDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return broker.OAuthClient{}, fmt.Errorf("metadata document: %w", err)
	}
	if doc.ClientID != id {
		return broker.OAuthClient{}, errors.New("metadata document client_id does not match its URL")
	}
	if len(doc.RedirectURIs) == 0 || len(doc.RedirectURIs) > maxRedirectURIs {
		return broker.OAuthClient{}, errors.New("metadata document needs 1 to 8 redirect_uris")
	}
	for _, r := range doc.RedirectURIs {
		if !s.redirectAllowed(r, u.Hostname()) {
			return broker.OAuthClient{}, fmt.Errorf("metadata document redirect URI %q not allowed", r)
		}
	}
	return broker.OAuthClient{
		ID: id, Kind: broker.OAuthClientCIMD, Name: clientName(doc.ClientName), RedirectURIs: doc.RedirectURIs,
		Created: now, LastUsed: now, Fetched: now,
	}, nil
}

// ---- Authorization ----

// Check validates an authorization request. A non-nil fatal error must be
// shown to the user (the client or redirect URI cannot be trusted); a
// redirectable error goes back to the client's redirect URI.
func (s *Server) Check(ctx context.Context, req AuthorizeRequest) (c Consent, fatal, redirectable *Error) {
	if req.ClientID == "" || len(req.ClientID) > 512 {
		return c, invalidRequest("client_id is missing"), nil
	}
	client, err := s.client(ctx, req.ClientID)
	if errors.Is(err, broker.ErrOAuthNotFound) {
		return c, oauthError(http.StatusBadRequest, "invalid_client", "unknown client"), nil
	}
	if err != nil {
		return c, errServer, nil
	}
	registered := func(r string) bool { return redirectMatches(r, req.RedirectURI) }
	if req.RedirectURI == "" || !slices.ContainsFunc(client.RedirectURIs, registered) {
		return c, invalidRequest("redirect_uri is not registered for this client"), nil
	}
	redirect, _ := url.Parse(req.RedirectURI)
	c = Consent{
		ClientID: client.ID, ClientName: client.Name, ClientKind: client.Kind,
		RedirectHost: redirect.Host, Resource: s.Resource(), Scope: Scope,
	}
	switch {
	case req.ResponseType != "code":
		return c, nil, oauthError(http.StatusBadRequest, "unsupported_response_type", "only response_type code is supported")
	case req.CodeChallengeMethod != "S256" || len(req.CodeChallenge) != 43:
		return c, nil, invalidRequest("PKCE with code_challenge_method S256 is required")
	case req.Resource != "" && strings.TrimRight(req.Resource, "/") != s.Resource():
		return c, nil, oauthError(http.StatusBadRequest, "invalid_target", "resource must be "+s.Resource())
	case req.Scope != "" && !slices.Equal(strings.Fields(req.Scope), []string{Scope}):
		return c, nil, oauthError(http.StatusBadRequest, "invalid_scope", "the only scope is "+Scope)
	case len(req.State) > 1024:
		return c, nil, invalidRequest("state is too long")
	}
	return c, nil, nil
}

// ErrorRedirect is the redirect URI carrying an error back to the client.
func (s *Server) ErrorRedirect(req AuthorizeRequest, e *Error) string {
	return withQuery(req.RedirectURI, map[string]string{
		"error": e.Code, "error_description": e.Description, "state": req.State, "iss": strings.TrimRight(s.Issuer, "/"),
	})
}

func withQuery(raw string, values map[string]string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	for k, v := range values {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// Decide records the signed-in user's decision and returns where to send
// the browser: the client's redirect URI with a code, or with
// access_denied.
func (s *Server) Decide(ctx context.Context, p broker.Principal, req AuthorizeRequest, approve bool) (string, error) {
	consent, fatal, redirectable := s.Check(ctx, req)
	if fatal != nil {
		return "", fatal
	}
	if redirectable != nil {
		return s.ErrorRedirect(req, redirectable), nil
	}
	if p.AccountKind == broker.AccountKindService {
		return "", oauthError(http.StatusForbidden, "access_denied", "service accounts cannot authorize clients")
	}
	if !approve {
		_ = s.audit(ctx, p.Subject, "authorize", consent.ClientName, broker.DecisionDeny, "denied", "user_declined")
		return s.ErrorRedirect(req, oauthError(http.StatusBadRequest, "access_denied", "the user declined")), nil
	}
	user, err := s.Users.Get(ctx, p.Subject)
	if err != nil || user.Disabled || user.Kind == broker.AccountKindService {
		return "", oauthError(http.StatusForbidden, "access_denied", "account unavailable")
	}
	code := secret("alo_")
	now := s.now()
	if err := s.audit(ctx, p.Subject, "authorize", consent.ClientName, broker.DecisionAllow, "code_issued", consent.ClientID); err != nil {
		return "", errServer
	}
	if err := s.Store.SaveCode(ctx, broker.OAuthCode{
		Hash: hash(code), ClientID: consent.ClientID, Subject: user.Username, RedirectURI: req.RedirectURI,
		Challenge: req.CodeChallenge, Resource: s.Resource(), Scope: Scope, Generation: user.Generation, Expires: now.Add(codeTTL),
	}); err != nil {
		return "", errServer
	}
	return withQuery(req.RedirectURI, map[string]string{"code": code, "state": req.State, "iss": strings.TrimRight(s.Issuer, "/")}), nil
}

// ---- Tokens ----

// Token serves the token endpoint.
func (s *Server) Token(ctx context.Context, req TokenRequest) (TokenResponse, error) {
	if req.ClientID == "" {
		return TokenResponse{}, oauthError(http.StatusUnauthorized, "invalid_client", "client_id is required")
	}
	if req.Resource != "" && strings.TrimRight(req.Resource, "/") != s.Resource() {
		return TokenResponse{}, oauthError(http.StatusBadRequest, "invalid_target", "resource must be "+s.Resource())
	}
	if req.Scope != "" && !slices.Equal(strings.Fields(req.Scope), []string{Scope}) {
		return TokenResponse{}, oauthError(http.StatusBadRequest, "invalid_scope", "the only scope is "+Scope)
	}
	switch req.GrantType {
	case "authorization_code":
		return s.exchangeCode(ctx, req)
	case "refresh_token":
		return s.refresh(ctx, req)
	}
	return TokenResponse{}, oauthError(http.StatusBadRequest, "unsupported_grant_type",
		"grant_type must be authorization_code or refresh_token")
}

func (s *Server) exchangeCode(ctx context.Context, req TokenRequest) (TokenResponse, error) {
	if !verifierPattern.MatchString(req.CodeVerifier) {
		return TokenResponse{}, invalidRequest("code_verifier must be 43 to 128 unreserved characters")
	}
	now := s.now()
	code, err := s.Store.TakeCode(ctx, hash(req.Code), now)
	if errors.Is(err, broker.ErrOAuthNotFound) {
		_ = s.audit(ctx, "", "token", req.ClientID, broker.DecisionDeny, "denied", "invalid_code")
		return TokenResponse{}, invalidGrant("authorization code invalid, expired or already used")
	}
	if err != nil {
		return TokenResponse{}, errServer
	}
	challenge := challengeOf(req.CodeVerifier)
	switch {
	case code.ClientID != req.ClientID:
		return TokenResponse{}, s.refuse(ctx, code.Subject, req.ClientID, "client_mismatch",
			invalidGrant("code was issued to another client"))
	case code.RedirectURI != req.RedirectURI:
		return TokenResponse{}, s.refuse(ctx, code.Subject, req.ClientID, "redirect_mismatch", invalidGrant("redirect_uri does not match"))
	case subtle.ConstantTimeCompare([]byte(challenge), []byte(code.Challenge)) != 1:
		return TokenResponse{}, s.refuse(ctx, code.Subject, req.ClientID, "pkce_failed", invalidGrant("code_verifier does not match"))
	}
	user, refused := s.activeUser(ctx, code.Subject, code.Generation)
	if refused != nil {
		return TokenResponse{}, s.refuse(ctx, code.Subject, req.ClientID, "account_changed", refused)
	}
	client, err := s.client(ctx, req.ClientID)
	if err != nil {
		return TokenResponse{}, s.refuse(ctx, code.Subject, req.ClientID, "client_gone", invalidGrant("client no longer registered"))
	}
	refresh := secret("alr_")
	family := broker.OAuthFamily{
		ID: newID(), ClientID: client.ID, ClientName: client.Name, Subject: user.Username, Resource: code.Resource, Scope: code.Scope,
		Generation: user.Generation, Created: now, LastUsed: now, Expires: now.Add(s.refreshTTL()),
	}
	if err := s.audit(ctx, user.Username, "token", client.Name, broker.DecisionAllow, "issued", family.ID); err != nil {
		return TokenResponse{}, errServer
	}
	first := broker.OAuthRefresh{Hash: hash(refresh), Family: family.ID, Expires: family.Expires}
	if err := s.Store.StartFamily(ctx, family, first); err != nil {
		return TokenResponse{}, errServer
	}
	_ = s.Store.TouchClient(ctx, client.ID, now)
	return s.issue(user, family, refresh, now)
}

func (s *Server) refresh(ctx context.Context, req TokenRequest) (TokenResponse, error) {
	now := s.now()
	next := secret("alr_")
	family, err := s.Store.FamilyOf(ctx, hash(req.RefreshToken))
	if errors.Is(err, broker.ErrOAuthNotFound) {
		_ = s.audit(ctx, "", "refresh", req.ClientID, broker.DecisionDeny, "denied", "invalid_refresh_token")
		return TokenResponse{}, invalidGrant("refresh token invalid or expired")
	}
	if err != nil {
		return TokenResponse{}, errServer
	}
	if family.ClientID != req.ClientID {
		// Someone else's token: whoever holds it is not its client.
		_ = s.Store.RevokeFamily(ctx, family.ID, "", now)
		return TokenResponse{}, s.refuse(ctx, family.Subject, req.ClientID, "client_mismatch",
			invalidGrant("refresh token was issued to another client"))
	}
	// Check the account and record the intent before spending the token:
	// a failure here must leave the token unspent, or the client's retry
	// would look like a replay and revoke the whole authorization.
	user, refused := s.activeUser(ctx, family.Subject, family.Generation)
	if refused != nil {
		_ = s.Store.RevokeFamily(ctx, family.ID, "", now)
		return TokenResponse{}, s.refuse(ctx, family.Subject, family.ClientName, "account_changed", refused)
	}
	if err := s.audit(ctx, user.Username, "refresh", family.ClientName, broker.DecisionAllow, "issued", family.ID); err != nil {
		return TokenResponse{}, errServer
	}
	successor := broker.OAuthRefresh{Hash: hash(next), Family: family.ID, Expires: family.Expires}
	rotated, err := s.Store.Rotate(ctx, hash(req.RefreshToken), successor, now)
	switch {
	case errors.Is(err, broker.ErrOAuthReplay):
		_ = s.audit(ctx, family.Subject, "refresh", family.ClientName, broker.DecisionDeny, broker.OutcomeRevoked, "refresh_token_replay")
		return TokenResponse{}, invalidGrant("refresh token reused; the authorization was revoked")
	case errors.Is(err, broker.ErrOAuthNotFound):
		return TokenResponse{}, s.refuse(ctx, family.Subject, family.ClientName, "authorization_ended",
			invalidGrant("authorization revoked or expired"))
	case err != nil:
		return TokenResponse{}, errServer
	}
	family = rotated
	_ = s.Store.TouchClient(ctx, family.ClientID, now)
	return s.issue(user, family, next, now)
}

// refuse audits a refused token request and returns e.
func (s *Server) refuse(ctx context.Context, subject, client, reason string, e *Error) *Error {
	_ = s.audit(ctx, subject, "token", client, broker.DecisionDeny, "denied", reason)
	return e
}

// activeUser returns the account if it may still act at generation.
func (s *Server) activeUser(ctx context.Context, subject string, generation int64) (broker.Account, *Error) {
	user, err := s.Users.Get(ctx, subject)
	if err != nil || user.Disabled || user.Kind == broker.AccountKindService || user.Generation != generation {
		return broker.Account{}, invalidGrant("the account was disabled or its credentials changed")
	}
	return user, nil
}

func (s *Server) issue(user broker.Account, family broker.OAuthFamily, refresh string, now time.Time) (TokenResponse, error) {
	ttl := s.accessTTL()
	if remaining := family.Expires.Sub(now); remaining < ttl {
		ttl = remaining
	}
	access, err := sign(s.Key, claims{
		Issuer: strings.TrimRight(s.Issuer, "/"), Subject: user.Username, Audience: family.Resource,
		Expires: now.Add(ttl).Unix(), IssuedAt: now.Unix(), ID: newID(), ClientID: family.ClientID, Scope: family.Scope,
		Family: family.ID, Generation: user.Generation, Roles: user.Roles, Tenant: user.Tenant,
	})
	if err != nil {
		return TokenResponse{}, errServer
	}
	return TokenResponse{
		AccessToken: access, TokenType: "Bearer", ExpiresIn: int64(ttl.Seconds()), RefreshToken: refresh, Scope: family.Scope,
	}, nil
}

// Revoke ends the authorization a refresh or access token belongs to
// (RFC 7009). Unknown tokens are not an error.
func (s *Server) Revoke(ctx context.Context, token, clientID string) error {
	now := s.now()
	var family broker.OAuthFamily
	var err error
	if c, verr := verify(s.Key, token); verr == nil {
		family, err = s.Store.Family(ctx, c.Family)
	} else {
		family, err = s.Store.FamilyOf(ctx, hash(token))
	}
	if errors.Is(err, broker.ErrOAuthNotFound) {
		return nil // unknown tokens are not an error (RFC 7009)
	}
	if err != nil {
		return errServer
	}
	if family.ClientID != clientID {
		return nil
	}
	if err := s.Store.RevokeFamily(ctx, family.ID, "", now); err != nil && !errors.Is(err, broker.ErrOAuthNotFound) {
		return errServer
	}
	_ = s.audit(ctx, family.Subject, "revoke", family.ClientName, broker.DecisionAllow, broker.OutcomeRevoked, family.ID)
	return nil
}

// ---- Resource server side ----

// ErrInvalidToken is any access token that does not authenticate.
var ErrInvalidToken = errors.New("access token invalid")

// Authenticate resolves an access token to the user it acts for. It
// implements broker.AuthN for the MCP endpoint.
func (s *Server) Authenticate(ctx context.Context, raw string, _ map[string]string) (broker.Principal, error) {
	if !LooksLikeAccessToken(raw) {
		return broker.Principal{}, ErrInvalidToken
	}
	c, err := verify(s.Key, raw)
	if err != nil {
		return broker.Principal{}, ErrInvalidToken
	}
	now := s.now()
	if c.Issuer != strings.TrimRight(s.Issuer, "/") || c.Audience != s.Resource() || !unixTime(c.Expires).After(now) {
		return broker.Principal{}, ErrInvalidToken
	}
	family, err := s.Store.Family(ctx, c.Family)
	if err != nil || family.Revoked != nil || !family.Expires.After(now) ||
		family.Subject != c.Subject || family.Generation != c.Generation {
		return broker.Principal{}, ErrInvalidToken
	}
	user, err := s.Users.Get(ctx, c.Subject)
	if err != nil || user.Disabled || user.Kind == broker.AccountKindService || user.Generation != c.Generation {
		return broker.Principal{}, ErrInvalidToken
	}
	name := family.ClientName
	if name == "" {
		name = family.ClientID
	}
	return user.Principal("oauth:" + agentName(name)), nil
}

// Sessions lists the user's live authorizations.
func (s *Server) Sessions(ctx context.Context, subject string) ([]broker.OAuthFamily, error) {
	return s.Store.Families(ctx, subject, s.now())
}

// RevokeSession ends one of the user's authorizations.
func (s *Server) RevokeSession(ctx context.Context, subject, id string) error {
	// Audit first: a revocation that cannot be recorded does not happen.
	if err := s.audit(ctx, subject, "revoke", broker.AgentConsole, broker.DecisionAllow, broker.OutcomeRevoked, id); err != nil {
		return err
	}
	return s.Store.RevokeFamily(ctx, id, subject, s.now())
}
