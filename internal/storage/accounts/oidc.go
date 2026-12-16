package accounts

import (
	"context"
	"database/sql"
	"errors"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

// UpsertOIDC records an SSO user at login, refreshing the grants their
// groups give them (used by their API tokens and console session). A local
// user of the same name is never taken over.
func (s *Store) UpsertOIDC(ctx context.Context, username string, grants Profile) (User, error) {
	grants.LarkOpenID = ""
	if !ValidUsername(username) || !validProfile(grants) {
		return User{}, iam.ErrAccountInvalid
	}
	// A replica that loses the insert race to another sign-in of the same
	// user updates the row the winner created.
	for range 2 {
		u, err := s.upsertOIDC(ctx, username, grants)
		if !errors.Is(err, iam.ErrAccountExists) {
			return u, err
		}
	}
	return User{}, iam.ErrAccountExists
}

func (s *Store) upsertOIDC(ctx context.Context, username string, grants Profile) (User, error) {
	u, err := s.mutate(ctx, username, func(r *row) error {
		if r.Source != SourceOIDC {
			return iam.ErrAccountSource
		}
		r.SystemRoles, r.Roles, r.Tenant, r.Environments, r.Scopes = grants.SystemRoles, grants.Roles, grants.Tenant, grants.Environments,
			grants.Scopes
		r.AccountProfile = normalized(r.AccountProfile)
		return nil
	})
	if !errors.Is(err, iam.ErrAccountNotFound) {
		return u, err
	}
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		return s.insert(ctx, tx, username, SourceOIDC, "", broker.AccountKindUser, grants, false, s.now())
	})
	if err != nil {
		// A unique-key violation from a concurrent sign-in surfaces as a
		// driver error: report it as ErrAccountExists so the caller retries.
		if _, lookErr := s.loadAny(context.WithoutCancel(ctx), s.db, `username = $1`, username); lookErr == nil {
			return User{}, iam.ErrAccountExists
		}
		return User{}, err
	}
	return s.Get(ctx, username)
}
