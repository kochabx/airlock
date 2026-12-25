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

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
)

const (
	changeTTL       = 5 * time.Minute
	changeSignHKDF  = "airlock-change-sign-v1"
)

// DeriveChangeSignHMACKey derives a domain-separated 32-byte HMAC-SHA256 signing key
// from the gateway's 32-byte SecretKey.
func DeriveChangeSignHMACKey(secretKey []byte) ([]byte, error) {
	if len(secretKey) == 0 {
		return nil, brokercp.ErrSignatureUnavailable
	}
	return hkdf.Key(sha256.New, secretKey, nil, changeSignHKDF, 32)
}

// ChangeGuard issues short-lived change challenges and verifies server-side
// signatures (Ed25519 when PublicKey is set, or HMAC-SHA256 otherwise).
type ChangeGuard struct {
	Store     brokercp.ChangeStore
	HMACKey   []byte
	PublicKey ed25519.PublicKey
	Now       func() time.Time
}

var _ brokercp.ChangeGuard = (*ChangeGuard)(nil)

func (g *ChangeGuard) now() time.Time {
	if g.Now != nil {
		return g.Now().UTC()
	}
	return time.Now().UTC()
}

func (g *ChangeGuard) configured() bool {
	return g != nil && g.Store != nil && (len(g.PublicKey) == ed25519.PublicKeySize || len(g.HMACKey) > 0)
}

// Authorize checks sigHeader ("<changeID>.<sig>"). When empty, it records a new
// pending ChangeIntent and returns ErrSignatureRequired with the challenge.
func (g *ChangeGuard) Authorize(
	ctx context.Context,
	domain, action, target, actor string,
	rawBody []byte,
	summary, sigHeader string,
) (*brokercp.ChangeChallenge, error) {
	if !g.configured() {
		return nil, brokercp.ErrSignatureUnavailable
	}
	now := g.now()
	payloadHash := brokercp.CanonicalPayloadHash(rawBody)
	sigHeader = strings.TrimSpace(sigHeader)
	if sigHeader == "" {
		var buf [12]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, err
		}
		id := "chg_" + hex.EncodeToString(buf[:])
		expiresAt := now.Add(changeTTL).Truncate(time.Second)
		intent := brokercp.ChangeIntent{
			ID:          id,
			Domain:      domain,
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
		return &brokercp.ChangeChallenge{
			ChangeID:  id,
			Domain:    domain,
			Command:   "airlock sign --id " + id,
			Summary:   summary,
			ExpiresAt: expiresAt,
		}, brokercp.ErrSignatureRequired
	}
	changeID, sig, ok := strings.Cut(sigHeader, ".")
	if !ok || changeID == "" || sig == "" {
		return nil, brokercp.ErrSignatureInvalid
	}
	intent, err := g.Store.GetChange(ctx, changeID)
	if err != nil {
		return nil, brokercp.ErrSignatureInvalid
	}
	if intent.Domain != domain ||
		intent.Action != action ||
		intent.Target != target ||
		intent.Actor != actor ||
		intent.PayloadHash != payloadHash ||
		!intent.ConsumedAt.IsZero() ||
		now.After(intent.ExpiresAt) {
		return nil, brokercp.ErrSignatureInvalid
	}
	var valid bool
	if len(g.PublicKey) == ed25519.PublicKeySize {
		valid = brokercp.VerifyEd25519(g.PublicKey, intent, sig)
	} else {
		valid = brokercp.VerifyHMAC(g.HMACKey, intent, sig)
	}
	if !valid {
		return nil, brokercp.ErrSignatureInvalid
	}
	consumed, err := g.Store.ConsumeChange(ctx, changeID, now)
	if err != nil {
		return nil, err
	}
	if !consumed {
		return nil, brokercp.ErrSignatureInvalid
	}
	return nil, nil
}
