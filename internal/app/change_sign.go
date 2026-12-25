package app

import (
	"fmt"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
)

// BuildChangeGuard constructs the change-signing guard from static config.
func BuildChangeGuard(cfg controlplane.Config, store brokercp.ChangeStore) (*manage.ChangeGuard, error) {
	return buildChangeGuard(cfg, store)
}

func buildChangeGuard(cfg controlplane.Config, store brokercp.ChangeStore) (*manage.ChangeGuard, error) {
	guard := &manage.ChangeGuard{Store: store}
	if cfg.SignPublicKey != "" {
		pub, err := brokercp.ParseEd25519PublicKey(cfg.SignPublicKey)
		if err != nil {
			return nil, fmt.Errorf("signPublicKey: %w", err)
		}
		guard.PublicKey = pub
		return guard, nil
	}
	if !cfg.SecretKey.IsZero() {
		secret, err := cfg.SecretKey.Reveal()
		if err != nil {
			return nil, fmt.Errorf("secretKey: %w", err)
		}
		hmacKey, err := manage.DeriveChangeSignHMACKey([]byte(secret))
		if err != nil {
			return nil, err
		}
		guard.HMACKey = hmacKey
	}
	return guard, nil
}
