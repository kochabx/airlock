package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

// Check validates an authorization request. A non-nil fatal error must be
// shown to the user (the client or redirect URI cannot be trusted); a
// redirectable error goes back to the client's redirect URI.
func (s *Server) Check(ctx context.Context, req AuthorizeRequest) (c Consent, fatal, redirectable *Error) {
	if req.ClientID == "" || len(req.ClientID) > 512 {
		return c, invalidRequest("client_id is missing"), nil
	}
	client, err := s.client(ctx, req.ClientID)
	if errors.Is(err, iam.ErrOAuthNotFound) {
		return c, oauthError(http.StatusBadRequest, iam.OAuthErrInvalidClient, "unknown client"), nil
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
	case req.CodeChallengeMethod != iam.OAuthPKCEMethodS256 || !challengePattern.MatchString(req.CodeChallenge):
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
		return "", oauthError(http.StatusForbidden, iam.OAuthErrAccessDenied, "service accounts cannot authorize clients")
	}
	if !approve {
		_ = s.audit(ctx, p.Subject, "authorize", consent.ClientName, broker.DecisionDeny, "denied", "user_declined")
		return s.ErrorRedirect(req, oauthError(http.StatusBadRequest, iam.OAuthErrAccessDenied, "the user declined")), nil
	}
	user, err := s.Users.Get(ctx, p.Subject)
	if err != nil || user.Disabled || user.Kind == broker.AccountKindService {
		return "", oauthError(http.StatusForbidden, iam.OAuthErrAccessDenied, "account unavailable")
	}
	code := secret("alo_")
	now := s.now()
	if err := s.audit(ctx, p.Subject, "authorize", consent.ClientName, broker.DecisionAllow, "code_issued", consent.ClientID); err != nil {
		return "", errServer
	}
	if err := s.Store.SaveCode(ctx, iam.OAuthCode{
		Hash: hash(code), ClientID: consent.ClientID, Subject: user.Username, RedirectURI: req.RedirectURI,
		Challenge: req.CodeChallenge, Resource: s.Resource(), Scope: Scope, Generation: user.Generation, Expires: now.Add(codeTTL),
	}); err != nil {
		return "", errServer
	}
	return withQuery(req.RedirectURI, map[string]string{"code": code, "state": req.State, "iss": strings.TrimRight(s.Issuer, "/")}), nil
}
