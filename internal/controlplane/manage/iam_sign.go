package manage

import (
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker/iam"
)

const (
	iamChangeTTL       = 5 * time.Minute
	iamSignHKDFInfo    = "airlock-iam-change-sign-v1"
)

// DeriveIAMSignHMACKey derives a domain-separated 32-byte HMAC-SHA256 signing key
// from the gateway's 32-byte SecretKey.
func DeriveIAMSignHMACKey(secretKey []byte) ([]byte, error) {
	if len(secretKey) == 0 {
		return nil, iam.ErrSignatureUnavailable
	}
	return hkdf.Key(sha256.New, secretKey, nil, iamSignHKDFInfo, 32)
}

// IAMChangeGuard issues short-lived change challenges and verifies server-side
// signatures (Ed25519 when PublicKey is set, or HMAC-SHA256 otherwise).
type IAMChangeGuard struct {
	Store     iam.ChangeStore
	HMACKey   []byte
	PublicKey ed25519.PublicKey
	Now       func() time.Time
}

var _ iam.ChangeGuard = (*IAMChangeGuard)(nil)

func (g *IAMChangeGuard) now() time.Time {
	if g.Now != nil {
		return g.Now().UTC()
	}
	return time.Now().UTC()
}

func (g *IAMChangeGuard) configured() bool {
	return g != nil && g.Store != nil && (len(g.PublicKey) == ed25519.PublicKeySize || len(g.HMACKey) > 0)
}

// Authorize checks sigHeader ("<changeID>.<sig>"). When empty, it records a new
// pending ChangeIntent and returns ErrSignatureRequired with the challenge.
func (g *IAMChangeGuard) Authorize(
	ctx context.Context,
	action, target, actor string,
	rawBody []byte,
	summary, sigHeader string,
) (*iam.ChangeChallenge, error) {
	if !g.configured() {
		return nil, iam.ErrSignatureUnavailable
	}
	now := g.now()
	payloadHash := iam.CanonicalPayloadHash(rawBody)
	sigHeader = strings.TrimSpace(sigHeader)
	if sigHeader == "" {
		var buf [12]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, err
		}
		id := "chg_" + hex.EncodeToString(buf[:])
		expiresAt := now.Add(iamChangeTTL).Truncate(time.Second)
		intent := iam.ChangeIntent{
			ID:          id,
			Action:      action,
			Target:      target,
			Actor:       actor,
			PayloadHash: payloadHash,
			Summary:     summary,
			ExpiresAt:   expiresAt,
			CreatedAt:   now,
		}
		if err := g.Store.CreateChange(ctx, intent); err != nil {
			return nil, err
		}
		return &iam.ChangeChallenge{
			ChangeID:  id,
			Command:   "airlock iam sign --id " + id,
			Summary:   summary,
			ExpiresAt: expiresAt,
		}, iam.ErrSignatureRequired
	}
	changeID, sig, ok := strings.Cut(sigHeader, ".")
	if !ok || changeID == "" || sig == "" {
		return nil, iam.ErrSignatureInvalid
	}
	intent, err := g.Store.GetChange(ctx, changeID)
	if err != nil {
		return nil, iam.ErrSignatureInvalid
	}
	if intent.Action != action ||
		intent.Target != target ||
		intent.Actor != actor ||
		intent.PayloadHash != payloadHash ||
		!intent.ConsumedAt.IsZero() ||
		now.After(intent.ExpiresAt) {
		return nil, iam.ErrSignatureInvalid
	}
	var valid bool
	if len(g.PublicKey) == ed25519.PublicKeySize {
		valid = iam.VerifyEd25519(g.PublicKey, intent, sig)
	} else {
		valid = iam.VerifyHMAC(g.HMACKey, intent, sig)
	}
	if !valid {
		return nil, iam.ErrSignatureInvalid
	}
	consumed, err := g.Store.ConsumeChange(ctx, changeID, now)
	if err != nil {
		return nil, err
	}
	if !consumed {
		return nil, iam.ErrSignatureInvalid
	}
	return nil, nil
}
