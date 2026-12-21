package iam

import (
	"context"
	"errors"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

// OAuth 2.1 authorization server records. The domain logic lives in
// internal/oauth; these are the shapes the store keeps.

// OAuth client kinds.
const (
	// OAuthClientDCR registered itself (RFC 7591).
	OAuthClientDCR = "dcr"
	// OAuthClientCIMD is identified by the URL of its Client ID Metadata
	// Document; the cached copy is refreshed when stale.
	OAuthClientCIMD = "cimd"
)

// OAuth 2.1 protocol constants and error codes.
const (
	OAuthGrantAuthorizationCode = "authorization_code"
	OAuthGrantRefreshToken      = "refresh_token"
	OAuthResponseTypeCode       = "code"
	OAuthPKCEMethodS256         = "S256"

	OAuthErrInvalidRequest = "invalid_request"
	OAuthErrInvalidClient  = "invalid_client"
	OAuthErrAccessDenied   = "access_denied"
	OAuthErrServerError    = "server_error"
)

// OAuthClient is a public client (no secret; PKCE protects its codes).
type OAuthClient struct {
	ID           string    `json:"id"`
	Kind         string    `json:"kind"`
	Name         string    `json:"name"`
	RedirectURIs []string  `json:"redirectUris"`
	Created      time.Time `json:"created"`
	LastUsed     time.Time `json:"lastUsed"`
	// Fetched is when a CIMD document was last read.
	Fetched time.Time `json:"fetched"`
}

// OAuthCode is a single-use authorization code, stored by its hash.
type OAuthCode struct {
	Hash        string
	ClientID    string
	Subject     string
	RedirectURI string
	// Challenge is the S256 PKCE code challenge.
	Challenge  string
	Resource   string
	Scope      string
	Generation int64
	Expires    time.Time
}

// OAuthFamily is one authorization: the chain of refresh tokens issued
// from one code. Revoking it ends every token of the chain.
type OAuthFamily struct {
	ID         string    `json:"id"`
	ClientID   string    `json:"clientId"`
	ClientName string    `json:"clientName"`
	Subject    string    `json:"subject"`
	Resource   string    `json:"resource"`
	Scope      string    `json:"scope"`
	Generation int64     `json:"-"`
	Created    time.Time `json:"created"`
	LastUsed   time.Time `json:"lastUsed"`
	// Expires bounds the whole chain (refresh tokens never extend it).
	Expires time.Time  `json:"expires"`
	Revoked *time.Time `json:"revoked,omitempty"`
}

// OAuthRefresh is one refresh token of a family, stored by its hash.
type OAuthRefresh struct {
	Hash    string
	Family  string
	Expires time.Time
}

var (
	// ErrOAuthNotFound is a missing, expired or already used record.
	ErrOAuthNotFound = errors.New("oauth record not found")
	// ErrOAuthReplay is a refresh token presented a second time: its family
	// has been revoked.
	ErrOAuthClientLimit = errors.New("OAuth client limit reached")
	ErrOAuthReplay      = errors.New("refresh token reused; authorization revoked")
)

// OAuthStore keeps clients, codes and refresh token families.
type OAuthStore interface {
	SaveClientLimited(ctx context.Context, c OAuthClient, maxClients int) error
	Client(ctx context.Context, id string) (OAuthClient, error)
	TouchClient(ctx context.Context, id string, at time.Time) error
	// CountClients counts registered (DCR) clients.
	CountClients(ctx context.Context) (int, error)
	// PruneClients deletes DCR clients unused since idleBefore that hold no
	// live authorization, and expired codes and refresh tokens.
	PruneClients(ctx context.Context, idleBefore, now time.Time) (int, error)

	SaveCode(ctx context.Context, c OAuthCode) error
	// TakeCode returns and deletes a live code; a second take fails.
	TakeCode(ctx context.Context, hash string, now time.Time) (OAuthCode, error)

	// StartFamily records a new authorization with its first refresh token.
	StartFamily(ctx context.Context, f OAuthFamily, first OAuthRefresh) error
	// Rotate spends refresh token hash and records next in its family. A
	// token spent before revokes the family and returns ErrOAuthReplay.
	Rotate(ctx context.Context, hash string, next OAuthRefresh, now time.Time) (OAuthFamily, error)
	// Family returns a family by ID (revoked or not).
	Family(ctx context.Context, id string) (OAuthFamily, error)
	// FamilyOf returns the family a refresh token belongs to.
	FamilyOf(ctx context.Context, hash string) (OAuthFamily, error)
	// RevokeFamily ends a family; subject, when set, must own it.
	RevokeFamily(ctx context.Context, id, subject string, now time.Time) error
	// Families lists a subject's live authorizations, newest first.
	Families(ctx context.Context, subject string, now time.Time) ([]OAuthFamily, error)
}

// ---- Protocol (transport-facing) ----

// OAuthError is an RFC 6749 error response.
type OAuthError struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
	Status      int    `json:"-"`
}

// OAuthRegisterRequest is the client metadata a client may register. Other
// RFC 7591 members are accepted and ignored.
type OAuthRegisterRequest struct {
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

// OAuthRegisterResponse is the registered client.
type OAuthRegisterResponse struct {
	ClientID                string   `json:"client_id"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

// OAuthAuthorizeRequest is an authorization request (query of /oauth/authorize).
type OAuthAuthorizeRequest struct {
	ResponseType        string `json:"responseType" form:"response_type"`
	ClientID            string `json:"clientId" form:"client_id"`
	RedirectURI         string `json:"redirectUri" form:"redirect_uri"`
	CodeChallenge       string `json:"codeChallenge" form:"code_challenge"`
	CodeChallengeMethod string `json:"codeChallengeMethod" form:"code_challenge_method"`
	State               string `json:"state" form:"state"`
	Resource            string `json:"resource" form:"resource"`
	Scope               string `json:"scope" form:"scope"`
}

// OAuthConsent is what the consent page shows.
type OAuthConsent struct {
	ClientID     string `json:"clientId"`
	ClientName   string `json:"clientName"`
	ClientKind   string `json:"clientKind"`
	RedirectHost string `json:"redirectHost"`
	Resource     string `json:"resource"`
	Scope        string `json:"scope"`
}

// OAuthTokenRequest is a token endpoint request (form-encoded).
type OAuthTokenRequest struct {
	GrantType    string `form:"grant_type"`
	Code         string `form:"code"`
	RedirectURI  string `form:"redirect_uri"`
	ClientID     string `form:"client_id"`
	CodeVerifier string `form:"code_verifier"`
	RefreshToken string `form:"refresh_token"`
	Resource     string `form:"resource"`
	Scope        string `form:"scope"`
}

// OAuthTokenResponse is a successful token response.
type OAuthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

func (e *OAuthError) Error() string { return e.Code + ": " + e.Description }

// OAuthServer is the built-in authorization server as transports see it.
type OAuthServer interface {
	broker.AuthN
	// Metadata is the RFC 8414 document; Resource the protected /mcp URL.
	Metadata() map[string]any
	Resource() string
	Register(ctx context.Context, req OAuthRegisterRequest) (OAuthRegisterResponse, error)
	// Check validates an authorization request: a fatal error is shown to
	// the user, a redirectable one sent back to the client.
	Check(ctx context.Context, req OAuthAuthorizeRequest) (c OAuthConsent, fatal, redirectable *OAuthError)
	ErrorRedirect(req OAuthAuthorizeRequest, e *OAuthError) string
	// Decide records the user's consent and returns where to send the browser.
	Decide(ctx context.Context, p broker.Principal, req OAuthAuthorizeRequest, approve bool) (string, error)
	Token(ctx context.Context, req OAuthTokenRequest) (OAuthTokenResponse, error)
	Revoke(ctx context.Context, token, clientID string) error
	Sessions(ctx context.Context, subject string) ([]OAuthFamily, error)
	RevokeSession(ctx context.Context, subject, id string) error
}
