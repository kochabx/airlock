package oauth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/netguard"
)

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
		if g != iam.OAuthGrantAuthorizationCode && g != iam.OAuthGrantRefreshToken {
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
	client := iam.OAuthClient{
		ID: "alc_" + newID(), Kind: iam.OAuthClientDCR, Name: clientName(req.ClientName),
		RedirectURIs: slices.Clone(req.RedirectURIs), Created: now, LastUsed: now,
	}
	if err := s.audit(ctx, "", "register", client.ID, broker.DecisionAllow, "registered", client.Name); err != nil {
		return RegisterResponse{}, errServer
	}
	if err := s.Store.SaveClientLimited(ctx, client, s.maxClients()); err != nil {
		if errors.Is(err, iam.ErrOAuthClientLimit) {
			_ = s.audit(ctx, "", "register", "", broker.DecisionDeny, "denied", "client_limit")
			return RegisterResponse{}, oauthError(http.StatusServiceUnavailable,
				"temporarily_unavailable", "client registration limit reached")
		}
		return RegisterResponse{}, errServer
	}
	return RegisterResponse{
		ClientID: client.ID, ClientIDIssuedAt: now.Unix(), ClientName: client.Name, RedirectURIs: client.RedirectURIs,
		GrantTypes: []string{iam.OAuthGrantAuthorizationCode, iam.OAuthGrantRefreshToken}, ResponseTypes: []string{iam.OAuthResponseTypeCode}, TokenEndpointAuthMethod: "none",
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
	case u.Scheme == "http" && netguard.IsLoopbackHost(u.Hostname()):
		return true
	case documentHost != "" && u.Scheme == "https" && strings.EqualFold(u.Hostname(), documentHost):
		return true
	}
	return false
}

// redirectMatches compares a requested redirect URI with a registered one:
// exactly, except that a loopback URI may use any port (RFC 8252 7.3).
func redirectMatches(registered, requested string) bool {
	a, errA := url.Parse(registered)
	b, errB := url.Parse(requested)
	if errA != nil || errB != nil || a.User != nil || b.User != nil || b.Fragment != "" {
		return false
	}
	if registered == requested {
		return true
	}
	if a.Scheme != "http" || !netguard.IsLoopbackHost(a.Hostname()) || b.Scheme != "http" {
		return false
	}
	hostMatch := strings.EqualFold(a.Hostname(), b.Hostname())
	if ip := net.ParseIP(a.Hostname()); ip != nil {
		hostMatch = ip.Equal(net.ParseIP(b.Hostname()))
	}
	return hostMatch && a.EscapedPath() == b.EscapedPath() && a.RawQuery == b.RawQuery && a.ForceQuery == b.ForceQuery
}
