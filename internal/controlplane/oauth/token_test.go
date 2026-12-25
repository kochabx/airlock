package oauth

import (
	"errors"
	"strings"
	"testing"
)

func TestSignVerify(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	tok, err := sign(key, claims{Issuer: "https://gw", Subject: "alice", Audience: "https://gw/mcp", Family: "f1", Generation: 3})
	if err != nil || !LooksLikeAccessToken(tok) {
		t.Fatalf("sign: %q %v", tok, err)
	}
	c, err := verify(key, tok)
	if err != nil || c.Subject != "alice" || c.Generation != 3 || c.Family != "f1" {
		t.Fatalf("verify: %+v %v", c, err)
	}
	if _, err := verify([]byte("another-key-another-key-another!"), tok); !errors.Is(err, errSignature) {
		t.Errorf("wrong key: %v", err)
	}
	parts := strings.Split(tok, ".")
	forged := parts[0] + "." + b64([]byte(`{"sub":"root"}`)) + "." + parts[2]
	if _, err := verify(key, forged); !errors.Is(err, errSignature) {
		t.Errorf("tampered payload: %v", err)
	}
	none := b64([]byte(`{"alg":"none","typ":"at+jwt"}`)) + "." + parts[1] + "."
	if _, err := verify(key, none); !errors.Is(err, errMalformed) {
		t.Errorf("alg none: %v", err)
	}
	for _, bad := range []string{"", "a.b", "a.b.c.d", strings.Repeat("x", 5000)} {
		if _, err := verify(key, bad); err == nil {
			t.Errorf("%q verified", bad)
		}
	}
}

func TestPKCEChallenge(t *testing.T) {
	// Cross-checked with: printf %s verifier | openssl dgst -sha256 -binary | base64url.
	if got := challengeOf("dBjftJeZ4CVP-mB92K27uhbUJU1p1r2W4hWkMNwrkTk"); got != "eNtVPUiIibnyIV5UrYGqbYd4KjotOubOdADhSyzIO2U" {
		t.Fatalf("challenge: %s", got)
	}
	if a, b := secret("x_"), secret("x_"); a == b || !strings.HasPrefix(a, "x_") || len(a) != 45 {
		t.Fatalf("secret: %q %q", a, b)
	}
}

func TestRedirectRules(t *testing.T) {
	s := &Server{RedirectURIs: []string{"https://app.example/cb"}}
	cases := []struct {
		uri, docHost string
		want         bool
	}{
		{"http://127.0.0.1:8123/cb", "", true},
		{"http://localhost/cb", "", true},
		{"http://[::1]:9/cb", "", true},
		{"https://app.example/cb", "", true},
		{"https://app.example/other", "", false},
		{"http://evil.example/cb", "", false},
		{"https://client.example/cb", "client.example", true},
		{"https://other.example/cb", "client.example", false},
		{"http://127.0.0.1/cb#frag", "", false},
		{"http://user@127.0.0.1/cb", "", false},
	}
	for _, c := range cases {
		if got := s.redirectAllowed(c.uri, c.docHost); got != c.want {
			t.Errorf("redirectAllowed(%q, %q) = %v", c.uri, c.docHost, got)
		}
	}
	match := []struct {
		reg, req string
		want     bool
	}{
		{"http://127.0.0.1:1/cb", "http://127.0.0.1:5555/cb", true},
		{"http://127.0.0.1:1/cb", "http://127.0.0.1:5555/other", false},
		{"http://127.0.0.1/cb", "http://localhost/cb", false},
		{"https://app.example/cb", "https://app.example:444/cb", false},
		{"https://app.example/cb", "https://app.example/cb", true},
	}
	for _, m := range match {
		if got := redirectMatches(m.reg, m.req); got != m.want {
			t.Errorf("redirectMatches(%q, %q) = %v", m.reg, m.req, got)
		}
	}
}
