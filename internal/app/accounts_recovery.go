package app

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

// Account recovery actions.
const (
	ResetPassword = "reset_password"
	ResetTOTP     = "reset_totp"
)

// RecoverAccount resets a local user's password (returning the temporary
// one) or TOTP, ending their sessions. The audit record is written first
// and a failed write refuses the change.
func recoverAccount(ctx context.Context, store iam.AccountStore, sink audit.Sink, action, username, actor string) (string, error) {
	u, err := store.Get(ctx, username)
	if err != nil {
		return "", fmt.Errorf("account %q: %w", username, err)
	}
	if u.Kind != broker.AccountKindUser {
		return "", fmt.Errorf("%q is a service account: it signs in with API tokens only", username)
	}
	if action == ResetPassword && u.Source != iam.AccountLocal {
		return "", fmt.Errorf("%q signs in with SSO: change the password at the identity provider", username)
	}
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
// one and returns it. It refuses once an administrator exists. The audit
// record is written first and a failed write refuses the change.
func reissueSetupToken(ctx context.Context, store iam.AccountStore, sink audit.Sink, newToken func() string, ttl time.Duration, actor string) (string, error) {
	need, err := store.NeedsSetup(ctx)
	if err != nil {
		return "", err
	}
	if !need {
		return "", errors.New("an administrator exists already: the setup token is retired; use airlock account reset-password <username> to recover a sign-in")
	}
	if err := sink.Write(ctx, broker.AuditEvent{
		Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: actor, Agent: "cli",
		Tool: "account_setup_token", Decision: string(broker.DecisionAllow), Reason: "reissue setup token",
		Result: "recovery_intent",
	}); err != nil {
		return "", fmt.Errorf("audit unavailable, nothing changed: %w", err)
	}
	token := newToken()
	if err := store.ReplaceSetupToken(ctx, token, ttl); err != nil {
		return "", err
	}
	return token, nil
}
