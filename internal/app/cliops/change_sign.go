package cliops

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

	"github.com/kochabx/airlock/internal/app"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/storage/sqlstore"
)

// OpenChanges opens the change-intent store in the configured durable database.
func OpenChanges(ctx context.Context, cfg controlplane.Config) (*sqlstore.ChangeStore, func() error, error) {
	if !cfg.Storage.Durable() {
		return nil, nil, errors.New("memory storage keeps no pending change intents")
	}
	db, err := app.OpenDB(ctx, cfg.Storage)
	if err != nil {
		return nil, nil, err
	}
	return sqlstore.OpenChanges(ctx, db), db.Close, nil
}

// LoadChangeIntent loads a pending change intent by ID from the approval database.
func LoadChangeIntent(ctx context.Context, cfg controlplane.Config, changeID string) (brokercp.ChangeIntent, error) {
	store, closeStore, err := OpenChanges(ctx, cfg)
	if err != nil {
		return brokercp.ChangeIntent{}, err
	}
	defer func() { _ = closeStore() }()
	return store.GetChange(ctx, changeID)
}

// SignChange signs a pending change intent using an Ed25519 private key file
// (when keyFile is non-empty) or the HMAC key derived from cfg.SecretKey.
func SignChange(ctx context.Context, cfg controlplane.Config, changeID, keyFile string) (brokercp.ChangeIntent, string, error) {
	intent, err := LoadChangeIntent(ctx, cfg, changeID)
	if err != nil {
		return brokercp.ChangeIntent{}, "", err
	}
	if keyFile != "" {
		priv, err := readEd25519PrivateKey(keyFile)
		if err != nil {
			return brokercp.ChangeIntent{}, "", err
		}
		return intent, intent.ID + "." + brokercp.SignEd25519(priv, intent), nil
	}
	if cfg.SignPublicKey != "" {
		return brokercp.ChangeIntent{}, "", errors.New("signPublicKey is configured: pass --key-file <path> to sign with the Ed25519 private key")
	}
	if cfg.SecretKey.IsZero() {
		return brokercp.ChangeIntent{}, "", errors.New("secretKey is not configured: set secretKey or configure signPublicKey + --key-file")
	}
	secret, err := cfg.SecretKey.Reveal()
	if err != nil {
		return brokercp.ChangeIntent{}, "", err
	}
	hmacKey, err := manage.DeriveChangeSignHMACKey([]byte(secret))
	if err != nil {
		return brokercp.ChangeIntent{}, "", err
	}
	return intent, intent.ID + "." + brokercp.SignHMAC(hmacKey, intent), nil
}

// GenerateSignKeypair generates a fresh Ed25519 keypair for out-of-band change signing.
func GenerateSignKeypair() (pubEncoded string, privPEM []byte, err error) {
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
	//nolint:gosec // Reads the operator-configured signing key file.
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
