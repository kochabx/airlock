package app

import (
	"context"
	"errors"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/ingress/httpserver"

	"github.com/kochabx/airlock/internal/storage/sqlstore"
)

func newOIDC(ctx context.Context, o *controlplane.OIDC) *httpserver.OIDC {
	groups := map[string]httpserver.GroupGrant{}
	for name, g := range o.Groups {
		groups[name] = httpserver.GroupGrant{
			SystemRoles: g.SystemRoles, Roles: g.Roles,
			Scopes: g.Scopes,
		}
	}
	return &httpserver.OIDC{
		Issuer: o.Issuer, Audience: o.Audience, JWKSURL: o.JWKSURL,
		SubjectClaim: o.SubjectClaim, AgentClaim: o.AgentClaim,
		GroupsClaim: o.GroupsClaim, Groups: groups, Lifetime: ctx,
	}
}

// accountOIDC reserves service-account subjects for credentials issued by Airlock.
type accountOIDC struct {
	inner broker.AuthN
	users iam.AccountStore
}

func (a accountOIDC) Authenticate(ctx context.Context, token string, md map[string]string) (broker.Principal, error) {
	p, err := a.inner.Authenticate(ctx, token, md)
	if err != nil {
		return broker.Principal{}, err
	}
	if a.users != nil {
		// Lookup sees deleted accounts too: a name once held by a service
		// account, or deleted, is never reused by an OIDC token.
		u, err := a.users.Lookup(ctx, p.Subject)
		switch {
		case errors.Is(err, iam.ErrAccountDeleted):
			return broker.Principal{}, httpserver.ErrUnauthenticated
		case err == nil && (u.Kind == broker.AccountKindService || u.Disabled):
			return broker.Principal{}, httpserver.ErrUnauthenticated
		case err != nil && !errors.Is(err, iam.ErrAccountNotFound):
			return broker.Principal{}, httpserver.ErrUnauthenticated
		}
	}
	p.AccountKind = broker.AccountKindUser
	return p, nil
}

// Authenticators resolves identities on the MCP and management planes.
func Authenticators(cfg controlplane.Config, users iam.AccountStore) (agent, management broker.AuthN) {
	return authenticators(context.Background(), cfg, users)
}

func authenticators(ctx context.Context, cfg controlplane.Config, users iam.AccountStore) (agent, management broker.AuthN) {
	tokens := sqlstore.TokenAuth{Store: users}
	agents := httpserver.Chain{tokens}
	people := httpserver.Chain{tokens}
	if o := cfg.OIDC; o != nil {
		oidc := accountOIDC{inner: newOIDC(ctx, o), users: users}
		agents, people = append(agents, oidc), append(people, oidc)
	}
	return agents, people
}
