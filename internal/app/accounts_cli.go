package app

import (
	"context"
	"errors"

	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/ingress/console"
	"github.com/kochabx/airlock/internal/storage/accounts"
)

// OpenAccounts opens the user table of cfg's approval database.
func OpenAccounts(ctx context.Context, cfg controlplane.Config) (*accounts.Store, func() error, error) {
	if !cfg.Storage.Durable() {
		return nil, nil, errors.New("memory storage keeps no accounts: nothing to recover")
	}
	db, err := OpenDB(ctx, cfg.Storage)
	if err != nil {
		return nil, nil, err
	}
	store, err := accounts.Open(ctx, db, nil)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return store, db.Close, nil
}

// RecoverAccount resets a local user's password or TOTP, ending their sessions.
func RecoverAccount(ctx context.Context, cfg controlplane.Config, store *accounts.Store, action, username, actor string) (string, error) {
	sink, closeAudit, err := OpenAudit(cfg)
	if err != nil {
		return "", err
	}
	defer func() { _ = closeAudit() }()
	return recoverAccount(ctx, store, sink, action, username, actor)
}

// ReissueSetupToken replaces the pending first-run setup token with a new one.
func ReissueSetupToken(ctx context.Context, cfg controlplane.Config, store *accounts.Store, actor string) (string, error) {
	sink, closeAudit, err := OpenAudit(cfg)
	if err != nil {
		return "", err
	}
	defer func() { _ = closeAudit() }()
	return reissueSetupToken(ctx, store, sink, console.NewSetupToken, setupTokenTTL, actor)
}
