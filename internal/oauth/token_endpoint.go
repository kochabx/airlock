package oauth

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

// Token serves the token endpoint.
func (s *Server) Token(ctx context.Context, req TokenRequest) (TokenResponse, error) {
	if len(s.Key) < 32 {
		return TokenResponse{}, errServer
	}
	if req.ClientID == "" {
		return TokenResponse{}, oauthError(http.StatusUnauthorized, iam.OAuthErrInvalidClient, "client_id is required")
	}
	if req.Resource != "" && strings.TrimRight(req.Resource, "/") != s.Resource() {
		return TokenResponse{}, oauthError(http.StatusBadRequest, "invalid_target", "resource must be "+s.Resource())
	}
	if req.Scope != "" && !slices.Equal(strings.Fields(req.Scope), []string{Scope}) {
		return TokenResponse{}, oauthError(http.StatusBadRequest, "invalid_scope", "the only scope is "+Scope)
	}
	switch req.GrantType {
	case iam.OAuthGrantAuthorizationCode:
		return s.exchangeCode(ctx, req)
	case iam.OAuthGrantRefreshToken:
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
	if errors.Is(err, iam.ErrOAuthNotFound) {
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
	family := iam.OAuthFamily{
		ID: newID(), ClientID: client.ID, ClientName: client.Name, Subject: user.Username, Resource: code.Resource, Scope: code.Scope,
		Generation: user.Generation, Created: now, LastUsed: now, Expires: now.Add(s.refreshTTL()),
	}
	if err := s.audit(ctx, user.Username, "token", client.Name, broker.DecisionAllow, "issued", family.ID); err != nil {
		return TokenResponse{}, errServer
	}
	first := iam.OAuthRefresh{Hash: hash(refresh), Family: family.ID, Expires: family.Expires}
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
	if errors.Is(err, iam.ErrOAuthNotFound) {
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
	// Check the account and token lifetime before spending the token.
	user, refused := s.activeUser(ctx, family.Subject, family.Generation)
	if refused != nil {
		_ = s.Store.RevokeFamily(ctx, family.ID, "", now)
		return TokenResponse{}, s.refuse(ctx, family.Subject, family.ClientName, "account_changed", refused)
	}
	if min(s.accessTTL(), family.Expires.Sub(now)) < time.Second && family.Expires.After(now) {
		return TokenResponse{}, invalidGrant("authorization is about to expire")
	}
	if err := s.audit(ctx, user.Username, "refresh", family.ClientName, broker.DecisionAllow, "rotate_intent", family.ID); err != nil {
		return TokenResponse{}, errServer
	}
	successor := iam.OAuthRefresh{Hash: hash(next), Family: family.ID, Expires: family.Expires}
	rotated, err := s.Store.Rotate(ctx, hash(req.RefreshToken), successor, now)
	switch {
	case errors.Is(err, iam.ErrOAuthReplay):
		_ = s.audit(ctx, family.Subject, "refresh", family.ClientName, broker.DecisionDeny, broker.OutcomeRevoked, "refresh_token_replay")
		return TokenResponse{}, invalidGrant("refresh token reused; the authorization was revoked")
	case errors.Is(err, iam.ErrOAuthNotFound):
		return TokenResponse{}, s.refuse(ctx, family.Subject, family.ClientName, "authorization_ended",
			invalidGrant("authorization revoked or expired"))
	case err != nil:
		return TokenResponse{}, errServer
	}
	family = rotated
	if err := s.audit(ctx, user.Username, "refresh", family.ClientName, broker.DecisionAllow, "issued", family.ID); err != nil {
		_ = s.Store.RevokeFamily(context.WithoutCancel(ctx), family.ID, "", now)
		return TokenResponse{}, errServer
	}
	_ = s.Store.TouchClient(ctx, family.ClientID, now)
	return s.issue(user, family, next, now)
}

// refuse audits a refused token request and returns e.
func (s *Server) refuse(ctx context.Context, subject, client, reason string, e *Error) *Error {
	_ = s.audit(ctx, subject, "token", client, broker.DecisionDeny, "denied", reason)
	return e
}

// activeUser returns the account if it may still act at generation.
func (s *Server) activeUser(ctx context.Context, subject string, generation int64) (iam.Account, *Error) {
	user, err := s.Users.Get(ctx, subject)
	if err != nil || user.Disabled || user.Kind == broker.AccountKindService || user.Generation != generation {
		return iam.Account{}, invalidGrant("the account was disabled or its credentials changed")
	}
	return user, nil
}

func (s *Server) issue(user iam.Account, family iam.OAuthFamily, refresh string, now time.Time) (TokenResponse, error) {
	ttl := s.accessTTL()
	if remaining := family.Expires.Sub(now); remaining < ttl {
		ttl = remaining
	}
	if ttl < time.Second {
		return TokenResponse{}, invalidGrant("authorization is about to expire")
	}
	access, err := sign(s.Key, claims{
		Issuer: strings.TrimRight(s.Issuer, "/"), Subject: user.Username, Audience: family.Resource,
		Expires: now.Add(ttl).Unix(), IssuedAt: now.Unix(), ID: newID(), ClientID: family.ClientID, Scope: family.Scope,
		Family: family.ID, Generation: user.Generation,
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
	var family iam.OAuthFamily
	var err error
	if c, verr := verify(s.Key, token); verr == nil {
		family, err = s.Store.Family(ctx, c.Family)
	} else {
		family, err = s.Store.FamilyOf(ctx, hash(token))
	}
	if errors.Is(err, iam.ErrOAuthNotFound) {
		return nil // unknown tokens are not an error (RFC 7009)
	}
	if err != nil {
		return errServer
	}
	if family.ClientID != clientID {
		return nil
	}
	auditErr := s.audit(ctx, family.Subject, "revoke", family.ClientName, broker.DecisionAllow, broker.OutcomeRevoked, family.ID)
	if auditErr != nil {
		return errServer
	}
	if err := s.Store.RevokeFamily(ctx, family.ID, "", now); err != nil && !errors.Is(err, iam.ErrOAuthNotFound) {
		return errServer
	}
	return nil
}
