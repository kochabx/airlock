package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
)

func buildIAMGuard(cfg controlplane.Config, store iam.ChangeStore) (*manage.IAMChangeGuard, error) {
	guard := &manage.IAMChangeGuard{Store: store}
	if cfg.IAMSignPublicKey != "" {
		pub, err := iam.ParseEd25519PublicKey(cfg.IAMSignPublicKey)
		if err != nil {
			return nil, fmt.Errorf("iamSignPublicKey: %w", err)
		}
		guard.PublicKey = pub
		return guard, nil
	}
	if !cfg.SecretKey.IsZero() {
		secret, err := cfg.SecretKey.Reveal()
		if err != nil {
			return nil, fmt.Errorf("secretKey: %w", err)
		}
		hmacKey, err := manage.DeriveIAMSignHMACKey([]byte(secret))
		if err != nil {
			return nil, err
		}
		guard.HMACKey = hmacKey
	}
	return guard, nil
}

// LoadIAMChange loads a pending IAM change intent by ID from the approval database.
func LoadIAMChange(ctx context.Context, cfg controlplane.Config, changeID string) (iam.ChangeIntent, error) {
	store, closeStore, err := OpenAccounts(ctx, cfg)
	if err != nil {
		return iam.ChangeIntent{}, err
	}
	defer func() { _ = closeStore() }()
	return store.GetChange(ctx, changeID)
}

// SignIAMChange signs a pending IAM change intent using an Ed25519 private key file
// (when keyFile is non-empty) or the HMAC key derived from cfg.SecretKey.
func SignIAMChange(ctx context.Context, cfg controlplane.Config, changeID, keyFile string) (iam.ChangeIntent, string, error) {
	intent, err := LoadIAMChange(ctx, cfg, changeID)
	if err != nil {
		return iam.ChangeIntent{}, "", err
	}
	if keyFile != "" {
		priv, err := readEd25519PrivateKey(keyFile)
		if err != nil {
			return iam.ChangeIntent{}, "", err
		}
		return intent, intent.ID + "." + iam.SignEd25519(priv, intent), nil
	}
	if cfg.IAMSignPublicKey != "" {
		return iam.ChangeIntent{}, "", errors.New("iamSignPublicKey is configured: pass --key-file <path> to sign with the Ed25519 private key")
	}
	if cfg.SecretKey.IsZero() {
		return iam.ChangeIntent{}, "", errors.New("secretKey is not configured: set secretKey or configure iamSignPublicKey + --key-file")
	}
	secret, err := cfg.SecretKey.Reveal()
	if err != nil {
		return iam.ChangeIntent{}, "", err
	}
	hmacKey, err := manage.DeriveIAMSignHMACKey([]byte(secret))
	if err != nil {
		return iam.ChangeIntent{}, "", err
	}
	return intent, intent.ID + "." + iam.SignHMAC(hmacKey, intent), nil
}

// GenerateIAMSignKeypair generates a fresh Ed25519 keypair for IAM change signing.
func GenerateIAMSignKeypair() (pubEncoded string, privPEM []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", nil, err
	}
	privPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	pubEncoded = base64.StdEncoding.EncodeToString(pub)
	return pubEncoded, privPEM, nil
}

func readEd25519PrivateKey(path string) (ed25519.PrivateKey, error) {
	//nolint:gosec // Reads the operator-configured IAM key file.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(raw); block != nil {
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS8 Ed25519 private key: %w", err)
		}
		key, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("PEM key is not an Ed25519 private key")
		}
		return key, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	trimmed = strings.TrimPrefix(trimmed, "ed25519:")
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err == nil {
		switch len(decoded) {
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(decoded), nil
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(decoded), nil
		}
	}
	return nil, errors.New("unsupported Ed25519 private key format (expected PKCS8 PEM or base64 seed/key)")
}
