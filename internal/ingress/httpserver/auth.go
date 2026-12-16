package httpserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/netguard"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sync/singleflight"
)

var ErrUnauthenticated = errors.New("unauthenticated")

// Static authenticates one bearer token as one principal.
type Static struct {
	Token     string
	Principal broker.Principal
}

var _ broker.AuthN = Static{}

func (s Static) Authenticate(ctx context.Context, rawToken string, md map[string]string) (broker.Principal, error) {
	return Tokens{s.Token: s.Principal}.Authenticate(ctx, rawToken, md)
}

// Tokens maps bearer tokens to principals. Every token is compared in
// constant time so lookup timing does not reveal which tokens exist.
type Tokens map[string]broker.Principal

func (t Tokens) Authenticate(_ context.Context, rawToken string, _ map[string]string) (broker.Principal, error) {
	var found broker.Principal
	ok := 0
	for token, principal := range t {
		if token != "" && subtle.ConstantTimeCompare([]byte(rawToken), []byte(token)) == 1 {
			found, ok = principal, 1
		}
	}
	if ok == 0 || rawToken == "" {
		return broker.Principal{}, ErrUnauthenticated
	}
	return found, nil
}

// Chain tries each authenticator in order.
type Chain []broker.AuthN

func (c Chain) Authenticate(ctx context.Context, rawToken string, md map[string]string) (broker.Principal, error) {
	for _, a := range c {
		if a == nil {
			continue
		}
		if principal, err := a.Authenticate(ctx, rawToken, md); err == nil {
			return principal, nil
		}
	}
	return broker.Principal{}, ErrUnauthenticated
}

// OIDC validates JWT access tokens against an issuer's JWKS and maps them
// to a principal. Only asymmetric algorithms are accepted. Every grant
// (roles, tenant, environments, namespaces) comes from Groups: the token
// only says who the caller is and which groups they are in, so a role
// string the IdP emits is never trusted on its own.
type OIDC struct {
	Issuer       string
	Audience     string
	JWKSURL      string
	SubjectClaim string
	AgentClaim   string
	// GroupsClaim names the IdP groups claim (default "groups"), possibly a
	// dotted path such as realm_access.roles; Groups maps its values to
	// grants. A token matching no group is refused.
	GroupsClaim string
	Groups      map[string]GroupGrant
	Client      *http.Client

	mu      sync.Mutex // guards keys, fetched and failed
	keys    map[string]any
	fetched time.Time
	failed  time.Time // last failed JWKS fetch, for backoff
	// refresh runs one JWKS fetch at a time; callers wait on their own ctx.
	refresh singleflight.Group
}

// idpRetryBackoff spaces fetches after an identity provider failed, so a
// burst of tokens cannot hammer a struggling provider.
const (
	IdPRetryBackoff = 10 * time.Second
	idpRetryBackoff = IdPRetryBackoff
)

// idpFetchTimeout bounds one fetch from the identity provider.
const (
	IdPFetchTimeout = 10 * time.Second
	idpFetchTimeout = IdPFetchTimeout
)

func (o *OIDC) Authenticate(ctx context.Context, rawToken string, _ map[string]string) (broker.Principal, error) {
	if strings.Count(rawToken, ".") != 2 {
		return broker.Principal{}, ErrUnauthenticated
	}
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(rawToken, claims, func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		return o.key(ctx, kid)
	}, jwt.WithIssuer(o.Issuer), jwt.WithAudience(o.Audience), jwt.WithExpirationRequired(), jwt.WithLeeway(clockSkew),
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "PS256"}))
	if err != nil {
		return broker.Principal{}, ErrUnauthenticated
	}
	claim := func(name, fallback string) string {
		value, _ := claimPath(claims, cmp(name, fallback)).(string)
		return value
	}
	list := func(name, fallback string) []string { return stringList(claimPath(claims, cmp(name, fallback))) }
	p := broker.Principal{Subject: claim(o.SubjectClaim, "sub"), Agent: claim(o.AgentClaim, "azp")}
	if p.Subject == "" || !applyGroups(&p, list(o.GroupsClaim, "groups"), o.Groups) {
		return broker.Principal{}, ErrUnauthenticated // fail closed: no matching group, no access
	}
	if p.Agent == "" {
		p.Agent = p.Subject
	}
	if len(p.AllowedEnvs) == 1 {
		p.Environment = p.AllowedEnvs[0]
	}
	return p, nil
}

// GroupGrant is what membership of one IdP group grants.
type GroupGrant struct {
	SystemRoles          []string
	Roles, Environments []string
	Scopes              map[string][]string
	Tenant              string
}

// applyGroups merges the grants of every configured group the caller is in:
// roles, environments and scopes are unions (a "*" value in a scope dimension means all),
// and the tenant is that of the first matching group with one, in token
// order. It reports whether any group matched.
func applyGroups(p *broker.Principal, groups []string, grants map[string]GroupGrant) bool {
	matched := false
	for _, name := range groups {
		g, ok := grants[name]
		if !ok {
			continue
		}
		matched = true
		p.SystemRoles = union(p.SystemRoles, g.SystemRoles)
		p.Roles = union(p.Roles, g.Roles)
		p.AllowedEnvs = union(p.AllowedEnvs, g.Environments)
		for key, vals := range g.Scopes {
			if len(vals) == 0 {
				continue
			}
			if p.AllowedScopes == nil {
				p.AllowedScopes = map[string][]string{}
			}
			p.AllowedScopes[key] = union(p.AllowedScopes[key], vals)
		}
		if p.Tenant == "" {
			p.Tenant = g.Tenant
		}
	}
	for key, vals := range p.AllowedScopes {
		if slices.Contains(vals, "*") {
			p.AllowedScopes[key] = []string{"*"}
		}
	}
	return matched
}

// union appends the values of add not already in base, keeping order.
func union(base, add []string) []string {
	for _, v := range add {
		if !slices.Contains(base, v) {
			base = append(base, v)
		}
	}
	return base
}

// claimPath resolves a dotted path such as realm_access.roles inside the
// token's claims. A claim whose own name contains dots is matched first.
func ClaimPath(claims map[string]any, path string) any { return claimPath(claims, path) }

func claimPath(claims map[string]any, path string) any {
	if v, ok := claims[path]; ok {
		return v
	}
	var current any = claims
	for part := range strings.SplitSeq(path, ".") {
		m, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		if current, ok = m[part]; !ok {
			return nil
		}
	}
	return current
}

// stringList reads a claim that is a JSON string array or a space-separated
// string (the OAuth scope style).
func stringList(v any) []string {
	var out []string
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	case string:
		out = strings.Fields(v)
	}
	return out
}

func cmp(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// key returns the verification key for kid, refreshing the JWKS at most
// once a minute for unknown key IDs and every ten minutes otherwise. No
// lock is held during the fetch: a caller whose key is cached (even if
// stale) uses it at once while one refresh runs in the background, and
// other callers wait for that refresh only as long as their context
// allows. After a failed fetch, none is tried for idpRetryBackoff.
func (o *OIDC) key(ctx context.Context, kid string) (any, error) {
	o.mu.Lock()
	cached, ok := o.keys[kid]
	fetched, failed := o.fetched, o.failed
	o.mu.Unlock()
	stale := time.Since(fetched) > jwksMaxAge
	if ok && !stale {
		return cached, nil
	}
	if !stale && time.Since(fetched) < time.Minute {
		return nil, fmt.Errorf("unknown key id %q", kid)
	}
	if time.Since(failed) < idpRetryBackoff {
		if ok {
			return cached, nil
		}
		return nil, errors.New("identity provider keys unavailable")
	}
	ch := o.refresh.DoChan("jwks", func() (any, error) {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), idpFetchTimeout)
		defer cancel()
		keys, err := fetchJWKS(fetchCtx, o.client(), o.JWKSURL)
		o.mu.Lock()
		defer o.mu.Unlock()
		if err != nil {
			o.failed = time.Now()
			return nil, err
		}
		o.keys, o.fetched = keys, time.Now()
		return keys, nil
	})
	if ok {
		return cached, nil // a stale key still verifies while the refresh runs
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		if key, found := res.Val.(map[string]any)[kid]; found {
			return key, nil
		}
		return nil, fmt.Errorf("unknown key id %q", kid)
	}
}

// oidcClient is the shared default IdP client: TLS 1.2+, and no redirects,
// so a JWKS fetch cannot be steered to another host or downgraded to http.
var oidcClient = &http.Client{
	Timeout:       idpTimeout,
	Transport:     netguard.NewTransport(netguard.TransportOptions{}),
	CheckRedirect: netguard.NoRedirect,
}

func (o *OIDC) HTTPClient() *http.Client { return o.client() }
func (o *OIDC) Key(ctx context.Context, kid string) (any, error) {
	return o.key(ctx, kid)
}

func (o *OIDC) client() *http.Client {
	if o.Client != nil {
		return o.Client
	}
	return oidcClient
}

func fetchJWKS(ctx context.Context, client *http.Client, url string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS returned HTTP %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct {
			Kid string   `json:"kid"`
			Kty string   `json:"kty"`
			Use string   `json:"use"`
			N   string   `json:"n"`
			E   string   `json:"e"`
			Crv string   `json:"crv"`
			X   string   `json:"x"`
			Y   string   `json:"y"`
			X5c []string `json:"x5c"`
		} `json:"keys"`
	}
	if err := json.UnmarshalRead(http.MaxBytesReader(nil, resp.Body, maxIdPResponseBytes), &set); err != nil {
		return nil, err
	}
	keys := map[string]any{}
	decode := func(s string) []byte { b, _ := base64.RawURLEncoding.DecodeString(s); return b }
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch k.Kty {
		case "RSA":
			n, e := new(big.Int).SetBytes(decode(k.N)), new(big.Int).SetBytes(decode(k.E))
			if n.BitLen() < 2048 || !e.IsInt64() {
				continue
			}
			keys[k.Kid] = &rsa.PublicKey{N: n, E: int(e.Int64())}
		case "EC":
			curve := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384()}[k.Crv]
			if curve == nil {
				continue
			}
			uncompressed := append(
				append([]byte{4}, leftPad(decode(k.X), (curve.Params().BitSize+7)/8)...),
				leftPad(decode(k.Y), (curve.Params().BitSize+7)/8)...)
			key, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
			if err != nil {
				continue
			}
			keys[k.Kid] = key
		default:
			if len(k.X5c) > 0 {
				der, err := base64.StdEncoding.DecodeString(k.X5c[0])
				if err == nil {
					if cert, err := x509.ParseCertificate(der); err == nil && strongKey(cert.PublicKey) {
						keys[k.Kid] = cert.PublicKey
					}
				}
			}
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("JWKS has no usable signing keys")
	}
	return keys, nil
}

// strongKey holds certificate keys (x5c) to the bar of the JWK branches:
// RSA of at least 2048 bits or ECDSA on P-256 / P-384.
func strongKey(key any) bool {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen() >= 2048
	case *ecdsa.PublicKey:
		return k.Curve == elliptic.P256() || k.Curve == elliptic.P384()
	}
	return false
}

func leftPad(b []byte, size int) []byte {
	if len(b) >= size {
		return b
	}
	return append(make([]byte, size-len(b)), b...)
}
