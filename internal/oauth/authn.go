package oauth

import (
	"context"
	"errors"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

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
func (s *Server) Sessions(ctx context.Context, subject string) ([]iam.OAuthFamily, error) {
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
