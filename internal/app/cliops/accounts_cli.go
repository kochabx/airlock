package cliops

import (
	"context"
	"errors"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/ingress/console"

	"github.com/kochabx/airlock/internal/storage/sqlstore"
)

// OpenAccounts opens the user table of cfg's approval database.
func OpenAccounts(ctx context.Context, cfg controlplane.Config) (*sqlstore.AccountStore, func() error, error) {
	if !cfg.Storage.Durable() {
		return nil, nil, errors.New("memory storage keeps no accounts: nothing to recover")
	}
	db, err := app.OpenDB(ctx, cfg.Storage)
	if err != nil {
		return nil, nil, err
	}
	store, err := sqlstore.OpenAccounts(ctx, db, nil)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return store, db.Close, nil
}

// RecoverAccount resets a local user's password or TOTP, ending their sessions.
func RecoverAccount(
	ctx context.Context, cfg controlplane.Config, store *sqlstore.AccountStore, action, username, actor string,
) (string, error) {
	sink, closeAudit, err := app.OpenAudit(cfg)
	if err != nil {
		return "", err
	}
	defer func() { _ = closeAudit() }()
	return recoverAccount(ctx, store, sink, action, username, actor)
}

// ReissueSetupToken replaces the pending first-run setup token with a new one.
func ReissueSetupToken(ctx context.Context, cfg controlplane.Config, store *sqlstore.AccountStore, actor string) (string, error) {
	sink, closeAudit, err := app.OpenAudit(cfg)
	if err != nil {
		return "", err
	}
	defer func() { _ = closeAudit() }()
	return reissueSetupToken(ctx, store, sink, console.NewSetupToken, app.SetupTokenTTL, actor)
}
