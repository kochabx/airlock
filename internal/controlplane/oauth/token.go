package oauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"strings"
	"time"
)

// Access tokens are JWTs (RFC 9068 "at+jwt") signed with HMAC-SHA256: only
// this gateway issues and verifies them, so no key is ever published. The
// claims say who and for which resource; whether the token still counts
// (account enabled, same generation, authorization not revoked) is checked
// against the database on every use.

// claims of an access token.
type claims struct {
	Issuer     string `json:"iss"`
	Subject    string `json:"sub"`
	Audience   string `json:"aud"`
	Expires    int64  `json:"exp"`
	IssuedAt   int64  `json:"iat"`
	ID         string `json:"jti"`
	ClientID   string `json:"client_id"`
	Scope      string `json:"scope,omitempty"`
	Family     string `json:"fam"`
	Generation int64  `json:"gen"`
}

var (
	errShortKey  = errors.New("access token signing key must be at least 32 bytes")
	errMalformed = errors.New("malformed access token")
	errSignature = errors.New("access token signature invalid")
	jwtHeader    = b64([]byte(`{"alg":"HS256","typ":"at+jwt"}`))
)

func b64(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

func sign(key []byte, c claims) (string, error) {
	if len(key) < 32 {
		return "", errShortKey
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	unsigned := jwtHeader + "." + b64(payload)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(unsigned))
	return unsigned + "." + b64(mac.Sum(nil)), nil
}

// verify checks the signature and header and decodes the claims; the
// caller checks issuer, audience and expiry.
func verify(key []byte, token string) (claims, error) {
	var c claims
	if len(key) < 32 {
		return c, errShortKey
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(token) > 4096 {
		return c, errMalformed
	}
	if parts[0] != jwtHeader {
		return c, errMalformed
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return c, errMalformed
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return c, errSignature
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return c, errMalformed
	}
	if err := json.Unmarshal(payload, &c); err != nil {
		return c, errMalformed
	}
	return c, nil
}

// LooksLikeAccessToken reports whether raw has the shape of a token this
// server issues, so other authenticators are not asked about it.
func LooksLikeAccessToken(raw string) bool { return strings.HasPrefix(raw, jwtHeader+".") }

// secret returns a random opaque token with prefix.
func secret(prefix string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return prefix + b64(b)
}

// hash is how codes and refresh tokens are stored.
func hash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// challengeOf computes the S256 PKCE challenge of a verifier.
func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return b64(sum[:])
}

// unixTime converts claim seconds.
func unixTime(s int64) time.Time { return time.Unix(s, 0) }
