package accounts

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/storage/sqldb"
	"golang.org/x/crypto/bcrypt"
)

// NeedsSetup reports whether the first administrator has not been created.
func (s *Store) NeedsSetup(ctx context.Context) (bool, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	var n int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM airlock_setup`).Scan(&n); err != nil {
		return false, err
	}
	return n == 0, nil
}

// IssueSetupToken stores the hash of token unless a live one exists, so
// replicas starting together print one token between them.
func (s *Store) IssueSetupToken(ctx context.Context, token string, ttl time.Duration) (bool, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	issued := false
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		now := s.now()
		var expires int64
		err := tx.QueryRowContext(ctx, `SELECT expires_unix FROM airlock_setup_tokens WHERE id = 1`).Scan(&expires)
		switch {
		case err == nil && expires > sqldb.UnixNano(now):
			return nil
		case err != nil && !errors.Is(err, sql.ErrNoRows):
			return err
		}
		sum := sha256.Sum256([]byte(token))
		if _, err := tx.ExecContext(ctx, `DELETE FROM airlock_setup_tokens WHERE id = 1`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_setup_tokens (id, token_hash, expires_unix) VALUES (1, $1, $2)`),
			hex.EncodeToString(sum[:]), sqldb.UnixNano(now.Add(ttl))); err != nil {
			return err
		}
		issued = true
		return nil
	})
	return issued, err
}

// ReplaceSetupToken stores the hash of token for ttl, retiring any pending
// one: the operator's way to a fresh token when the replica that logged the
// live one is gone (airlock account setup-token).
func (s *Store) ReplaceSetupToken(ctx context.Context, token string, ttl time.Duration) error {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	return s.db.WithTx(ctx, func(tx *sql.Tx) error {
		sum := sha256.Sum256([]byte(token))
		if _, err := tx.ExecContext(ctx, `DELETE FROM airlock_setup_tokens WHERE id = 1`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_setup_tokens (id, token_hash, expires_unix) VALUES (1, $1, $2)`),
			hex.EncodeToString(sum[:]), sqldb.UnixNano(s.now().Add(ttl)))
		return err
	})
}

// CheckSetupToken compares token with the live setup token in constant time.
func (s *Store) CheckSetupToken(ctx context.Context, token string) (bool, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	var stored string
	var expires int64
	err := s.db.QueryRowContext(ctx, `SELECT token_hash, expires_unix FROM airlock_setup_tokens WHERE id = 1`).Scan(&stored, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256([]byte(token))
	given := hex.EncodeToString(sum[:])
	return expires > sqldb.UnixNano(s.now()) && subtle.ConstantTimeCompare([]byte(given), []byte(stored)) == 1, nil
}

// Bootstrap creates the first administrator (roles admin and approver).
// It succeeds once per database.
func (s *Store) Bootstrap(ctx context.Context, username, password string) (User, error) {
	if !ValidUsername(username) || !validPassword(password) {
		return User{}, iam.ErrAccountInvalid
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), s.cost)
	if err != nil {
		return User{}, err
	}
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		now := s.now()
		var n int64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM airlock_setup`).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return iam.ErrSetupDone
		}
		if _, err := tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_setup (id, username, done_unix) VALUES (1, $1, $2)`),
			username, sqldb.UnixNano(now)); err != nil {
			// Another replica may have won the race; anything else (a lost
			// connection) is reported as it is.
			if done, checkErr := s.NeedsSetup(context.WithoutCancel(ctx)); checkErr == nil && !done {
				return iam.ErrSetupDone
			}
			return err
		}
		profile := Profile{SystemRoles: []string{iam.RoleAdmin, iam.RoleApprover, iam.RoleBreakGlass}}
		if err := s.insert(ctx, tx, username, SourceLocal, string(hash), broker.AccountKindUser, profile, false, now); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM airlock_setup_tokens`)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return s.Get(ctx, username)
}
