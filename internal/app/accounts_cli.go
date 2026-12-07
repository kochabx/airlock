package app

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/ingress"
	"github.com/kochabx/airlock/internal/storage/accounts"
)

// Local account recovery for the CLI (airlock account …). It works on the
// approval database directly, so it needs what the setup token needs:
// access to the gateway's configuration and database. It is the way back in
// when the only administrator lost their password or TOTP device.

// Account recovery actions.
const (
	ResetPassword = "reset_password"
	ResetTOTP     = "reset_totp"
)

// OpenAccounts opens the user table of cfg's approval database. Neither
// recovery action needs the TOTP encryption key: a password reset writes a
// bcrypt hash and a TOTP reset clears the key.
func OpenAccounts(ctx context.Context, cfg controlplane.Config) (*accounts.Store, func() error, error) {
	if cfg.Storage.Mode == controlplane.StorageMemory {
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

// RecoverAccount resets a local user's password (returning the temporary
// one) or TOTP, ending their sessions. The audit record is written first
// and a failed write refuses the change.
func RecoverAccount(ctx context.Context, cfg controlplane.Config, store *accounts.Store, action, username, actor string) (string, error) {
	u, err := store.Get(ctx, username)
	if err != nil {
		return "", fmt.Errorf("account %q: %w", username, err)
	}
	if u.Kind != broker.AccountKindUser {
		return "", fmt.Errorf("%q is a service account: it signs in with API tokens only", username)
	}
	if action == ResetPassword && u.Source != accounts.SourceLocal {
		return "", fmt.Errorf("%q signs in with SSO: change the password at the identity provider", username)
	}
	sink, closeAudit, err := OpenAudit(cfg)
	if err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	defer func() { _ = closeAudit() }()
	if err := sink.Write(ctx, broker.AuditEvent{
		Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: actor, Agent: "cli",
		Tool: "account_" + action, Decision: string(broker.DecisionAllow), Reason: "user " + username,
		Result: "recovery_intent",
	}); err != nil {
		return "", fmt.Errorf("audit unavailable, nothing changed: %w", err)
	}
	switch action {
	case ResetPassword:
		return store.ResetPassword(ctx, username)
	case ResetTOTP:
		return "", store.ResetTOTP(ctx, username)
	}
	return "", fmt.Errorf("unknown action %q", action)
}

// ReissueSetupToken replaces the pending first-run setup token with a new
// one and returns it, for when the replica that logged the live token is gone
// or its log rotated. It refuses once an administrator exists (use
// reset-password then). The audit record is written first and a failed
// write refuses the change.
func ReissueSetupToken(ctx context.Context, cfg controlplane.Config, store *accounts.Store, actor string) (string, error) {
	need, err := store.NeedsSetup(ctx)
	if err != nil {
		return "", err
	}
	if !need {
		return "", errors.New("an administrator exists already: the setup token is retired; use airlock account reset-password <username> to recover a sign-in")
	}
	sink, closeAudit, err := OpenAudit(cfg)
	if err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	defer func() { _ = closeAudit() }()
	if err := sink.Write(ctx, broker.AuditEvent{
		Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: actor, Agent: "cli",
		Tool: "account_setup_token", Decision: string(broker.DecisionAllow), Reason: "reissue setup token",
		Result: "recovery_intent",
	}); err != nil {
		return "", fmt.Errorf("audit unavailable, nothing changed: %w", err)
	}
	token := ingress.NewSetupToken()
	if err := store.ReplaceSetupToken(ctx, token, setupTokenTTL); err != nil {
		return "", err
	}
	return token, nil
}
