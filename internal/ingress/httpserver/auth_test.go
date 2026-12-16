package httpserver

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json/v2"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kochabx/airlock/internal/broker"
)

// testIdP serves a JWKS and signs tokens for it.
func testIdP(t *testing.T) (jwksURL string, sign func(jwt.MapClaims) string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, map[string]any{"keys": []any{map[string]any{
			"kid": "k1", "kty": "RSA", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(jwks.Close)
	return jwks.URL, func(claims jwt.MapClaims) string {
		t.Helper()
		base := jwt.MapClaims{"iss": "https://idp.example", "aud": "airlock", "exp": time.Now().Add(time.Hour).Unix()}
		maps.Copy(base, claims)
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, base)
		token.Header["kid"] = "k1"
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
}

func TestClaimPath(t *testing.T) {
	claims := map[string]any{
		"sub":             "u1",
		"realm_access":    map[string]any{"roles": []any{"sre", "dev"}},
		"resource_access": map[string]any{"airlock": map[string]any{"roles": "observer dev"}},
		"https://x.io/t":  "dotted-name",
	}
	for path, want := range map[string][]string{
		"realm_access.roles":            {"sre", "dev"},
		"resource_access.airlock.roles": {"observer", "dev"},
		"realm_access.missing":          nil,
		"sub.deeper":                    nil,
	} {
		if got := stringList(claimPath(claims, path)); !slices.Equal(got, want) {
			t.Errorf("%s: got %v want %v", path, got, want)
		}
	}
	if claimPath(claims, "https://x.io/t") != "dotted-name" {
		t.Error("claim whose name contains dots not found")
	}
}

func TestApplyGroups(t *testing.T) {
	grants := map[string]GroupGrant{
		"team-a":    {Roles: []string{"dev"}, Tenant: "orders", Environments: []string{"staging"}, Scopes: map[string][]string{"namespace": {"team-a"}}},
		"team-b":    {Roles: []string{"dev", "observer"}, Tenant: "payments", Environments: []string{"staging", "prod"}, Scopes: map[string][]string{"namespace": {"team-b"}}},
		"platform":  {Roles: []string{"sre"}, Scopes: map[string][]string{"namespace": {"*"}}},
		"no-tenant": {Roles: []string{"observer"}},
	}
	for name, c := range map[string]struct {
		groups     []string
		roles      []string
		tenant     string
		envs, nses []string
		matched    bool
	}{
		"single":     {[]string{"team-a"}, []string{"dev"}, "orders", []string{"staging"}, []string{"team-a"}, true},
		"union":      {[]string{"team-a", "team-b"}, []string{"dev", "observer"}, "orders", []string{"staging", "prod"}, []string{"team-a", "team-b"}, true},
		"first wins": {[]string{"no-tenant", "team-b", "team-a"}, []string{"observer", "dev"}, "payments", []string{"staging", "prod"}, []string{"team-b", "team-a"}, true},
		"wildcard":   {[]string{"team-a", "platform"}, []string{"dev", "sre"}, "orders", []string{"staging"}, []string{"*"}, true},
		"unknown":    {[]string{"elsewhere"}, nil, "", nil, nil, false},
	} {
		var p broker.Principal
		matched := applyGroups(&p, c.groups, grants)
		if matched != c.matched || !slices.Equal(p.Roles, c.roles) || p.Tenant != c.tenant || !slices.Equal(p.AllowedEnvs, c.envs) || !slices.Equal(p.AllowedScopes["namespace"], c.nses) {
			t.Errorf("%s: %+v matched=%v", name, p, matched)
		}
	}
}

// TestOIDCGroupsEndToEnd: a nested groups claim maps to a principal, and a
// token matching no group fails whatever role claims it carries.
func TestOIDCGroupsEndToEnd(t *testing.T) {
	jwksURL, sign := testIdP(t)
	o := &OIDC{
		Issuer: "https://idp.example", Audience: "airlock", JWKSURL: jwksURL,
		GroupsClaim: "realm_access.groups",
		Groups: map[string]GroupGrant{
			"/team-a": {Roles: []string{"dev"}, Tenant: "orders", Scopes: map[string][]string{"namespace": {"team-a"}}},
			"/sre":    {Roles: []string{"sre"}, Scopes: map[string][]string{"namespace": {"*"}}},
		},
	}
	p, err := o.Authenticate(t.Context(), sign(jwt.MapClaims{
		"sub":          "alice",
		"realm_access": map[string]any{"groups": []any{"/team-a", "/other"}},
		"roles":        []any{"admin"},
	}), nil)
	if err != nil || !slices.Equal(p.Roles, []string{"dev"}) || p.Tenant != "orders" || !slices.Equal(p.AllowedScopes["namespace"], []string{"team-a"}) {
		t.Fatalf("group grant: %+v %v", p, err)
	}
	if _, err := o.Authenticate(t.Context(), sign(jwt.MapClaims{"sub": "mallory", "realm_access": map[string]any{"groups": []any{"/other"}}, "roles": []any{"admin"}}), nil); err == nil {
		t.Fatal("token without a matching group was accepted")
	}
	// Keycloak realm roles work the same way through groupsClaim.
	o.GroupsClaim = "realm_access.roles"
	o.Groups = map[string]GroupGrant{"airlock-sre": {Roles: []string{"sre"}, SystemRoles: []string{"approver"}}}
	p, err = o.Authenticate(t.Context(), sign(jwt.MapClaims{"sub": "bob", "realm_access": map[string]any{"roles": []any{"airlock-sre", "offline_access"}}}), nil)
	if err != nil || !slices.Equal(p.Roles, []string{"sre"}) || !slices.Equal(p.SystemRoles, []string{"approver"}) {
		t.Fatalf("realm roles: %+v %v", p, err)
	}
}

// TestStrongKey: certificate keys meet the same bar as JWK keys.
func TestStrongKey(t *testing.T) {
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	strong, _ := rsa.GenerateKey(rand.Reader, 2048)
	if strongKey(&weak.PublicKey) || !strongKey(&strong.PublicKey) || strongKey("ed25519") {
		t.Fatal("strongKey accepted a weak key or refused a strong one")
	}
}
