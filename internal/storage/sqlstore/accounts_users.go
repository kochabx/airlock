package sqlstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/storage/sqldb"
	"golang.org/x/crypto/bcrypt"
)

// Get returns a user by name.
func (s *AccountStore) Get(ctx context.Context, username string) (User, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	r, err := s.load(ctx, s.db, `username = $1`, username)
	return r.User, err
}

// Lookup returns a user by name, telling a deleted account
// (iam.ErrAccountDeleted) apart from one that never existed
// (iam.ErrAccountNotFound).
func (s *AccountStore) Lookup(ctx context.Context, username string) (User, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	r, err := s.loadAny(ctx, s.db, `username = $1`, username)
	if err == nil && r.deleted {
		return r.User, iam.ErrAccountDeleted
	}
	return r.User, err
}

// ByLarkOpenID returns the user a Feishu/Lark card click acts as.
func (s *AccountStore) ByLarkOpenID(ctx context.Context, openID string) (User, error) {
	if openID == "" {
		return User{}, iam.ErrAccountNotFound
	}
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	r, err := s.load(ctx, s.db, `lark_open_id = $1`, openID)
	return r.User, err
}

// List returns users sorted by name, at most MaxList.
func (s *AccountStore) List(ctx context.Context) ([]User, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `SELECT `+accountColumns+` FROM airlock_users WHERE deleted = 0 ORDER BY username LIMIT `+
		strconv.Itoa(MaxList))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := []User{}
	for rows.Next() {
		r, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, r.User)
	}
	return users, rows.Err()
}

func (s *AccountStore) insert(ctx context.Context, tx *sql.Tx, username, source, hash string,
	kind broker.AccountKind, p Profile, mustChange bool,
	now time.Time,
) error {
	p = normalized(p)
	doc, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if _, err := s.loadAny(ctx, tx, `username = $1`, username); err == nil {
		return iam.ErrAccountExists
	} else if !errors.Is(err, iam.ErrAccountNotFound) {
		return err
	}
	if err := s.checkUnique(ctx, tx, username, p); err != nil {
		return err
	}
	nowUnix := sqldb.UnixNano(now)
	_, err = tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_users (`+userColumns+`, lark_open_id)
		VALUES ($1, $2, $3, $4, '', $5, 0, $6, 1, $7, $8, $9)`),
		username, source, kind, hash, string(doc), bit(mustChange), nowUnix, nowUnix, p.LarkOpenID)
	return err
}

// checkUnique refuses a Lark open_id another user holds.
func (s *AccountStore) checkUnique(ctx context.Context, tx *sql.Tx, username string, p Profile) error {
	if p.LarkOpenID != "" {
		other, err := s.load(ctx, tx, `lark_open_id = $1`, p.LarkOpenID)
		switch {
		case err == nil && other.Username != username:
			return fmt.Errorf("%w: larkOpenId", iam.ErrAccountValueInUse)
		case err != nil && !errors.Is(err, iam.ErrAccountNotFound):
			return err
		}
	}
	return nil
}

// Create adds a local user with a temporary password they must change at
// first login.
func (s *AccountStore) Create(ctx context.Context, username string, p Profile) (User, string, error) {
	return s.CreateUser(ctx, username, p, false)
}

// CreateUser is Create that can store the user disabled in the same
// transaction.
func (s *AccountStore) CreateUser(ctx context.Context, username string, p Profile, disabled bool) (User, string, error) {
	if !ValidUsername(username) || !validProfile(p) {
		return User{}, "", iam.ErrAccountInvalid
	}
	temp := TemporaryPassword()
	hash, err := bcrypt.GenerateFromPassword([]byte(temp), s.cost)
	if err != nil {
		return User{}, "", err
	}
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		if err := s.insert(ctx, tx, username, SourceLocal, string(hash), broker.AccountKindUser, p, true, s.now()); err != nil {
			return err
		}
		if disabled {
			if _, err := tx.ExecContext(ctx, s.db.Rebind("UPDATE airlock_users SET disabled = 1 WHERE username = $1"),
				username); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return User{}, "", err
	}
	u, err := s.Get(ctx, username)
	return u, temp, err
}

// checkServiceProfile says why a service-account profile is refused, so
// the console can show the admin what to fix.
func checkServiceProfile(p Profile) error {
	switch {
	case !validProfile(p):
		return iam.ErrAccountInvalid
	case len(p.SystemRoles) != 0:
		return fmt.Errorf("%w: a service account cannot hold system roles", iam.ErrAccountInvalid)
	case len(p.Roles) == 0:
		return fmt.Errorf("%w: a service account needs at least one business role", iam.ErrAccountInvalid)
	case p.LarkOpenID != "":
		return fmt.Errorf("%w: service accounts take no Lark open_id", iam.ErrAccountInvalid)
	}
	return nil
}

func (s *AccountStore) CreateService(ctx context.Context, username string, p Profile, disabled bool) (User, error) {
	if !ValidUsername(username) {
		return User{}, iam.ErrAccountInvalid
	}
	if err := checkServiceProfile(p); err != nil {
		return User{}, err
	}
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		if err := s.insert(ctx, tx, username, SourceLocal, "", broker.AccountKindService, p, false, s.now()); err != nil {
			return err
		}
		if disabled {
			if _, err := tx.ExecContext(ctx, s.db.Rebind("UPDATE airlock_users SET disabled = 1 WHERE username = $1"),
				username); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return s.Get(ctx, username)
}

// Update replaces a user's profile and disabled flag. For OIDC users the
// grants (roles and resource scopes) come from oidc.groups at
// each login, so only the Lark open_id and disabled change.
func (s *AccountStore) Update(ctx context.Context, username string, p Profile, disabled bool) (User, error) {
	if !validProfile(p) {
		return User{}, iam.ErrAccountInvalid
	}
	return s.mutate(ctx, username, func(r *row) error {
		if r.Kind == broker.AccountKindService {
			if err := checkServiceProfile(p); err != nil {
				return err
			}
		}
		if r.Source == SourceOIDC {
			p.SystemRoles, p.Roles, p.Scopes = r.SystemRoles, r.Roles, r.Scopes
		}
		if disabled && !r.Disabled {
			r.Generation++
		}
		r.AccountProfile, r.Disabled = normalized(p), disabled
		return nil
	})
}

// Delete removes credentials and keeps the subject reserved for historical plans.
func (s *AccountStore) Delete(ctx context.Context, username string) error {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	return s.db.WithTx(ctx, func(tx *sql.Tx) error {
		where := `username = $1`
		if s.db.Postgres() {
			where += " FOR UPDATE"
		}
		r, err := s.load(ctx, tx, where, username)
		if err != nil {
			return err
		}
		if !r.Disabled && slices.Contains(r.SystemRoles, iam.RoleAdmin) {
			ok, err := s.hasOtherActiveAdmin(ctx, tx, username)
			if err != nil {
				return err
			}
			if !ok {
				return iam.ErrLastAdmin
			}
		}
		if err := s.db.ExecCAS(ctx, tx, `UPDATE airlock_users SET deleted = 1, disabled = 1,
			password_hash = '', totp_secret = '', profile = '{}', lark_open_id = '', must_change = 0,
			generation = generation + 1, updated_unix = $1 WHERE username = $2 AND deleted = 0`,
			iam.ErrAccountNotFound, sqldb.UnixNano(s.now()), username); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.db.Rebind("DELETE FROM airlock_api_tokens WHERE owner = $1"), username)
		return err
	})
}

// mutate loads a user in a transaction, applies change and writes it back.
func (s *AccountStore) mutate(ctx context.Context, username string, change func(*row) error) (User, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	var out row
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		where := `username = $1`
		if s.db.Postgres() {
			where += " FOR UPDATE"
		}
		r, err := s.load(ctx, tx, where, username)
		if err != nil {
			return err
		}
		wasActiveAdmin := !r.Disabled && slices.Contains(r.SystemRoles, iam.RoleAdmin)
		if err := change(&r); err != nil {
			return err
		}
		willBeActiveAdmin := !r.Disabled && slices.Contains(r.SystemRoles, iam.RoleAdmin)
		if wasActiveAdmin && !willBeActiveAdmin {
			ok, err := s.hasOtherActiveAdmin(ctx, tx, username)
			if err != nil {
				return err
			}
			if !ok {
				return iam.ErrLastAdmin
			}
		}
		if err := s.checkUnique(ctx, tx, username, r.AccountProfile); err != nil {
			return err
		}
		doc, err := json.Marshal(r.AccountProfile)
		if err != nil {
			return err
		}
		if err := s.db.ExecCAS(ctx, tx, `UPDATE airlock_users SET password_hash = $1, totp_secret = $2, profile = $3,
			lark_open_id = $4, disabled = $5, must_change = $6, generation = $7, updated_unix = $8 WHERE username = $9`,
			iam.ErrAccountNotFound,
			r.hash, r.totp, string(doc), r.LarkOpenID, bit(r.Disabled), bit(r.MustChangePassword), r.Generation,
			sqldb.UnixNano(s.now()), username); err != nil {
			return err
		}
		r.TOTPEnrolled = r.totp != ""
		out = r
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return out.User, nil
}

// hasOtherActiveAdmin reports whether another non-deleted, enabled account holds RoleAdmin.
//
// Two transactions each demoting a different admin would otherwise both see
// the other as active and leave none (write skew). On PostgreSQL a
// transaction-scoped advisory lock serializes every such check, and the
// second one reads after the first commits; SQLite already runs one writer
// at a time.
func (s *AccountStore) hasOtherActiveAdmin(ctx context.Context, tx *sql.Tx, excludeUsername string) (bool, error) {
	if s.db.Postgres() {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, adminGuardLock); err != nil {
			return false, err
		}
	}
	rows, err := tx.QueryContext(ctx, s.db.Rebind(`SELECT profile FROM airlock_users WHERE deleted = 0 AND disabled = 0 AND username != $1`), excludeUsername)
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return false, err
		}
		var p Profile
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &p); err != nil {
				return false, err
			}
		}
		if slices.Contains(p.SystemRoles, iam.RoleAdmin) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// adminGuardLock is the advisory lock key for last-admin checks.
const adminGuardLock int64 = 0x6169726c6f636b01 // "airlock" + 1

var (
	dummyOnce sync.Once
	dummyHash []byte
)

// CheckPassword verifies a local user's password. Unknown, disabled and
// OIDC users fail the same way and take as long, so the answer does not
// reveal which usernames exist.
func (s *AccountStore) CheckPassword(ctx context.Context, username, password string) (User, error) {
	dummyOnce.Do(func() { dummyHash, _ = bcrypt.GenerateFromPassword([]byte("airlock-dummy-password"), PasswordCost) })
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	r, err := s.load(ctx, s.db, `username = $1`, username)
	if err != nil && !errors.Is(err, iam.ErrAccountNotFound) {
		return User{}, err
	}
	hash := dummyHash
	usable := err == nil && r.Kind == broker.AccountKindUser && r.Source == SourceLocal && r.hash != "" && !r.Disabled
	if usable {
		hash = []byte(r.hash)
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(password)) != nil || !usable || len(password) > MaxPassword {
		return User{}, iam.ErrBadCredentials
	}
	return r.User, nil
}

// SetPassword sets a local user's password and ends their sessions.
// mustChange forces another change at the next login (temporary password).
func (s *AccountStore) SetPassword(ctx context.Context, username, password string, mustChange bool) (User, error) {
	if !validPassword(password) {
		return User{}, iam.ErrAccountInvalid
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), s.cost)
	if err != nil {
		return User{}, err
	}
	return s.mutate(ctx, username, func(r *row) error {
		if r.Kind != broker.AccountKindUser || r.Source != SourceLocal {
			return fmt.Errorf("%w: OIDC users sign in at the identity provider", iam.ErrAccountInvalid)
		}
		r.hash, r.MustChangePassword = string(hash), mustChange
		r.Generation++
		return nil
	})
}

// ResetPassword gives a local user a new temporary password.
func (s *AccountStore) ResetPassword(ctx context.Context, username string) (string, error) {
	temp := TemporaryPassword()
	_, err := s.SetPassword(ctx, username, temp, true)
	return temp, err
}

// TemporaryPassword is 20 random base32 characters (100 bits).
func TemporaryPassword() string {
	b := make([]byte, 13)
	_, _ = rand.Read(b)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))[:20]
}

// EndSessions ends every console session of a user (sign-out): sessions
// are stateless cookies, so only a new generation revokes a copied one.
func (s *AccountStore) EndSessions(ctx context.Context, username string) error {
	_, err := s.mutate(ctx, username, func(r *row) error {
		if r.Kind != broker.AccountKindUser {
			return iam.ErrAccountInvalid
		}
		r.Generation++
		return nil
	})
	return err
}
