package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/storage/oauthstore"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

type stubUsers map[string]iam.Account

func (u stubUsers) Get(_ context.Context, username string) (iam.Account, error) {
	acc, ok := u[username]
	if !ok {
		return iam.Account{}, iam.ErrAccountNotFound
	}
	return acc, nil
}

type stubAudit struct {
	fail   bool
	events []broker.AuditEvent
}

func (a *stubAudit) Write(_ context.Context, ev broker.AuditEvent) error {
	if a.fail {
		return errors.New("audit down")
	}
	a.events = append(a.events, ev)
	return nil
}

func newTestServer(t *testing.T, users stubUsers, audit *stubAudit) (*Server, iam.OAuthStore) {
	t.Helper()
	db, err := sqldb.Open(t.Context(), sqldb.SQLite, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := oauthstore.Open(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	srv := &Server{
		Issuer:                  "https://airlock.example",
		Key:                     []byte("0123456789abcdef0123456789abcdef"),
		RedirectURIs:            []string{"https://app.example/callback"},
		ClientMetadataDocuments: true,
		Store:                   store,
		Users:                   users,
		Audit:                   audit,
		Now:                     func() time.Time { return now },
	}
	return srv, store
}

func s256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestServerRegisterCheckDecideTokenRefreshRevoke(t *testing.T) {
	audit := &stubAudit{}
	users := stubUsers{
		"alice": {Username: "alice", Source: "local", Generation: 1, SystemRoles: []string{iam.RoleApprover}},
	}
	srv, _ := newTestServer(t, users, audit)

	// Reject non-loopback unregistered redirect URI.
	if _, err := srv.Register(t.Context(), RegisterRequest{
		ClientName:   "evil",
		RedirectURIs: []string{"https://evil.example/cb"},
	}); err == nil {
		t.Fatal("expected foreign redirect URI to be rejected")
	}

	// Register valid DCR client.
	reg, err := srv.Register(t.Context(), RegisterRequest{
		ClientName:              "Claude",
		RedirectURIs:            []string{"http://127.0.0.1:41234/cb"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethod: "none",
	})
	if err != nil || reg.ClientID == "" {
		t.Fatalf("register: %+v %v", reg, err)
	}

	verifier := "verifier-verifier-verifier-verifier-verifier-012345"
	authReq := AuthorizeRequest{
		ResponseType:        "code",
		ClientID:            reg.ClientID,
		RedirectURI:         "http://127.0.0.1:41234/cb",
		CodeChallenge:       s256Challenge(verifier),
		CodeChallengeMethod: "S256",
		Resource:            "https://airlock.example/mcp",
		Scope:               "mcp",
		State:               "st1",
	}

	// Check validates request and returns consent.
	consent, fatalErr, redirErr := srv.Check(t.Context(), authReq)
	if fatalErr != nil || redirErr != nil || consent.ClientID != reg.ClientID || consent.ClientKind != "dcr" {
		t.Fatalf("check: consent=%+v fatal=%v redir=%v", consent, fatalErr, redirErr)
	}

	// Decide issues code; Token exchanges code for access + refresh tokens.
	p := broker.Principal{Subject: "alice"}
	cbURL, err := srv.Decide(t.Context(), p, authReq, true)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	parsedCB, err := url.Parse(cbURL)
	if err != nil {
		t.Fatal(err)
	}
	code := parsedCB.Query().Get("code")
	if code == "" {
		t.Fatalf("missing code in %q", cbURL)
	}

	tok, err := srv.Token(t.Context(), TokenRequest{
		GrantType:    "authorization_code",
		Code:         code,
		RedirectURI:  authReq.RedirectURI,
		ClientID:     reg.ClientID,
		CodeVerifier: verifier,
		Resource:     authReq.Resource,
	})
	if err != nil || tok.AccessToken == "" || tok.RefreshToken == "" {
		t.Fatalf("exchange token: %+v %v", tok, err)
	}

	// Authenticate accepts issued access token.
	authed, err := srv.Authenticate(t.Context(), tok.AccessToken, nil)
	if err != nil || authed.Subject != "alice" {
		t.Fatalf("authenticate: %+v %v", authed, err)
	}

	// Refresh fails closed if audit fails, WITHOUT rotating/burning the token.
	audit.fail = true
	if _, err := srv.Token(t.Context(), TokenRequest{
		GrantType:    "refresh_token",
		RefreshToken: tok.RefreshToken,
		ClientID:     reg.ClientID,
	}); err == nil {
		t.Fatal("expected refresh to fail when audit fails")
	}
	audit.fail = false

	// Now refresh succeeds because token was not burned on audit failure.
	refreshed, err := srv.Token(t.Context(), TokenRequest{
		GrantType:    "refresh_token",
		RefreshToken: tok.RefreshToken,
		ClientID:     reg.ClientID,
	})
	if err != nil || refreshed.RefreshToken == tok.RefreshToken {
		t.Fatalf("refresh: %+v %v", refreshed, err)
	}

	// Replay of spent refresh token revokes the family.
	if _, err := srv.Token(t.Context(), TokenRequest{
		GrantType:    "refresh_token",
		RefreshToken: tok.RefreshToken,
		ClientID:     reg.ClientID,
	}); err == nil {
		t.Fatal("expected replay detection to fail")
	}

	// Revoke on unknown token returns nil (RFC 7009).
	if err := srv.Revoke(t.Context(), "air_rt_nonexistent", reg.ClientID); err != nil {
		t.Fatalf("revoke unknown: %v", err)
	}
}

func TestServerCIMDSingleflight(t *testing.T) {
	audit := &stubAudit{}
	srv, _ := newTestServer(t, stubUsers{}, audit)
	var fetches atomic.Int32
	srv.Fetch = func(_ context.Context, rawURL string) ([]byte, error) {
		fetches.Add(1)
		return []byte(`{"client_id":"` + rawURL + `","client_name":"CIMD App","redirect_uris":["http://127.0.0.1:50000/cb"],"token_endpoint_auth_method":"none"}`), nil
	}
	clientID := "https://client.example/oauth-client.json"
	for range 3 {
		_, fatalErr, redirErr := srv.Check(t.Context(), AuthorizeRequest{
			ResponseType:        "code",
			ClientID:            clientID,
			RedirectURI:         "http://127.0.0.1:50000/cb",
			CodeChallenge:       s256Challenge("verifier-verifier-verifier-verifier-verifier-012345"),
			CodeChallengeMethod: "S256",
		})
		if fatalErr != nil || redirErr != nil {
			t.Fatalf("CIMD check: fatal=%v redir=%v", fatalErr, redirErr)
		}
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected 1 cached CIMD fetch, got %d", fetches.Load())
	}
}
