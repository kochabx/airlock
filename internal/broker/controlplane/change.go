package controlplane

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// HeaderSignature carries an out-of-band server-signed change token
// formatted as "<changeID>.<base64url-signature>".
const HeaderSignature = "X-Airlock-Signature"

var (
	ErrSignatureRequired    = errors.New("server-side signature is required")
	ErrSignatureInvalid     = errors.New("signature is invalid, expired, or already used")
	ErrSignatureUnavailable = errors.New("change signing is unavailable")
)

const signDomainSeparator = "airlock:change-sign:v1"

// ChangeIntent is a short-lived, single-use pending mutation bound to a
// specific domain, action, target, actor, and canonical request body hash.
type ChangeIntent struct {
	ID          string    `json:"id"`
	Domain      string    `json:"domain"`
	Action      string    `json:"action"`
	Target      string    `json:"target"`
	Actor       string    `json:"actor"`
	PayloadHash string    `json:"payloadHash"`
	Summary     string    `json:"summary"`
	ExpiresAt   time.Time `json:"expiresAt"`
	ConsumedAt  time.Time `json:"consumedAt,omitzero"`
	CreatedAt   time.Time `json:"createdAt"`
}

// ChangeChallenge is returned with ErrSignatureRequired so the operator can
// inspect and sign the pending change on the server.
type ChangeChallenge struct {
	ChangeID  string    `json:"changeId"`
	Domain    string    `json:"domain"`
	Command   string    `json:"command"`
	Summary   string    `json:"summary"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// ChangeStore persists short-lived change intents and consumes them atomically.
type ChangeStore interface {
	CreateChange(ctx context.Context, intent ChangeIntent) error
	GetChange(ctx context.Context, id string) (ChangeIntent, error)
	ConsumeChange(ctx context.Context, id string, now time.Time) (bool, error)
}

// ChangeGuard enforces server-side out-of-band authorization for high-risk mutations.
type ChangeGuard interface {
	Authorize(ctx context.Context, domain, action, target, actor string, rawBody []byte, summary, sigHeader string) (*ChangeChallenge, error)
}

// CanonicalPayloadHash returns the hex-encoded SHA-256 of rawBody.
func CanonicalPayloadHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func signingMessage(intent ChangeIntent) []byte {
	return []byte(strings.Join([]string{
		signDomainSeparator,
		intent.Domain,
		intent.ID,
		intent.Action,
		intent.Target,
		intent.Actor,
		intent.PayloadHash,
		fmt.Sprintf("%d", intent.ExpiresAt.UTC().Unix()),
	}, "\x00"))
}

// SignHMAC signs intent with an HMAC-SHA256 key and returns base64url(sig).
func SignHMAC(key []byte, intent ChangeIntent) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(signingMessage(intent))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyHMAC checks sig against intent using key in constant time.
func VerifyHMAC(key []byte, intent ChangeIntent, sig string) bool {
	got, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(sig))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(signingMessage(intent))
	want := mac.Sum(nil)
	return subtle.ConstantTimeCompare(got, want) == 1
}

// SignEd25519 signs intent with an Ed25519 private key and returns base64url(sig).
func SignEd25519(priv ed25519.PrivateKey, intent ChangeIntent) string {
	sig := ed25519.Sign(priv, signingMessage(intent))
	return base64.RawURLEncoding.EncodeToString(sig)
}

// VerifyEd25519 checks sig against intent using pub.
func VerifyEd25519(pub ed25519.PublicKey, intent ChangeIntent, sig string) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(sig))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, signingMessage(intent), raw)
}

// ParseEd25519PublicKey decodes a 32-byte Ed25519 public key from hex or base64/base64url.
func ParseEd25519PublicKey(raw string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty Ed25519 public key")
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, errors.New("signPublicKey must be a 32-byte Ed25519 public key in hex or base64")
}
