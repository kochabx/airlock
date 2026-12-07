package accounts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/storage/schema"
	"github.com/kochabx/airlock/internal/storage/sqldb"

	"golang.org/x/crypto/bcrypt"
)

// Sealer encrypts a value bound to an ID (approval's plan-document sealer).
type Sealer interface {
	Seal(id string, plain []byte) (string, error)
	Open(id, stored string) ([]byte, error)
}

var (
	_ broker.AccountAuthenticator = (*Store)(nil)
	_ broker.AccountDirectory     = (*Store)(nil)
	_ broker.AccountBootstrap     = (*Store)(nil)
	_ broker.AccountSecurity      = (*Store)(nil)
	_ broker.TokenManager         = (*Store)(nil)
)

// Store keeps users, TOTP keys and API tokens in the plan database.
type Store struct {
	db *sqldb.DB
	// sealer encrypts TOTP keys at rest. Enrollment requires a key.
	sealer Sealer
	// Now is the clock (tests).
	Now func() time.Time
	// cost is the bcrypt cost for new hashes.
	cost int
}

// PasswordCost is the bcrypt cost stores opened from now on use for new
// hashes. Test suites that create many users lower it explicitly (in an
// init of a _test.go file); production keeps bcryptCost. The store does not
// import "testing", which would register -test.* flags in the CLI.
var PasswordCost = bcryptCost

const (
	queryTimeout = 5 * time.Second
	bcryptCost   = 12
	// lastUsedEvery bounds how often a token's last-used time is written.
	// lastUsedEvery throttles the last-used write on token authentication.
	lastUsedEvery = 5 * time.Minute
)

// Open opens the account tables in db, migrating the schema first. A nil sealer disables TOTP
// enrollment.
func Open(ctx context.Context, db *sqldb.DB, sealer Sealer) (*Store, error) {
	s := &Store{db: db, sealer: sealer, cost: PasswordCost}
	if err := schema.Migrate(ctx, db); err != nil {
		return nil, fmt.Errorf("accounts schema: %w", err)
	}
	return s, nil
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func ctxTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, queryTimeout)
}

func bit(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// row is a stored user with its secrets.
type row struct {
	User
	hash, totp string
	deleted    bool
}

const userColumns = `username, source, kind, password_hash, totp_secret, profile, disabled, must_change, generation, created_unix, updated_unix`

const accountColumns = userColumns + ", deleted"

type scanner interface{ Scan(dest ...any) error }

func scanUser(sc scanner) (row, error) {
	var raw rawRow
	targets := raw.targets()
	if err := sc.Scan(targets[:]...); err != nil {
		return row{}, err
	}
	return raw.row()
}

// rawRow receives the accountColumns of one account.
type rawRow struct {
	r                                               row
	profile                                         string
	deleted, disabled, mustChange, created, updated int64
}

func (raw *rawRow) targets() [12]any {
	return [12]any{&raw.r.Username, &raw.r.Source, &raw.r.Kind, &raw.r.hash, &raw.r.totp, &raw.profile,
		&raw.disabled, &raw.mustChange, &raw.r.Generation, &raw.created, &raw.updated, &raw.deleted}
}

func (raw *rawRow) row() (row, error) {
	r := raw.r
	if err := json.Unmarshal([]byte(raw.profile), &r.AccountProfile); err != nil {
		return row{}, fmt.Errorf("user %s profile: %w", r.Username, err)
	}
	r.AccountProfile = normalized(r.AccountProfile)
	r.deleted = raw.deleted == 1
	r.Disabled, r.MustChangePassword, r.TOTPEnrolled = raw.disabled == 1, raw.mustChange == 1, r.totp != ""
	r.Created, r.Updated = time.Unix(0, raw.created).UTC(), time.Unix(0, raw.updated).UTC()
	return r, nil
}

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// load reads one live account; a deleted account is broker.ErrAccountNotFound.
func (s *Store) load(ctx context.Context, q rowQuerier, where string, arg any) (row, error) {
	r, err := s.loadAny(ctx, q, where, arg)
	if err == nil && r.deleted {
		return row{}, broker.ErrAccountNotFound
	}
	return r, err
}

// loadAny reads one account even if deleted. Only the name check on insert
// uses it: a deleted account's name stays reserved for its historical plans.
func (s *Store) loadAny(ctx context.Context, q rowQuerier, where string, arg any) (row, error) {
	r, err := scanUser(q.QueryRowContext(ctx, s.db.Rebind(`SELECT `+accountColumns+` FROM airlock_users WHERE `+where), arg))
	if errors.Is(err, sql.ErrNoRows) {
		return row{}, broker.ErrAccountNotFound
	}
	return r, err
}

// Get returns a user by name.
func (s *Store) Get(ctx context.Context, username string) (User, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	r, err := s.load(ctx, s.db, `username = $1`, username)
	return r.User, err
}

// Lookup returns a user by name, telling a deleted account
// (broker.ErrAccountDeleted) apart from one that never existed
// (broker.ErrAccountNotFound).
func (s *Store) Lookup(ctx context.Context, username string) (User, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	r, err := s.loadAny(ctx, s.db, `username = $1`, username)
	if err == nil && r.deleted {
		return r.User, broker.ErrAccountDeleted
	}
	return r.User, err
}

// ByLarkOpenID returns the user a Feishu/Lark card click acts as.
func (s *Store) ByLarkOpenID(ctx context.Context, openID string) (User, error) {
	if openID == "" {
		return User{}, broker.ErrAccountNotFound
	}
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	r, err := s.load(ctx, s.db, `lark_open_id = $1`, openID)
	return r.User, err
}

// MaxList bounds one account or token listing.
const MaxList = 5000

// List returns users sorted by name, at most MaxList.
func (s *Store) List(ctx context.Context) ([]User, error) {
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
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.now()
	var expires int64
	err = tx.QueryRowContext(ctx, `SELECT expires_unix FROM airlock_setup_tokens WHERE id = 1`).Scan(&expires)
	switch {
	case err == nil && expires > now.UnixNano():
		return false, nil
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return false, err
	}
	sum := sha256.Sum256([]byte(token))
	if _, err := tx.ExecContext(ctx, `DELETE FROM airlock_setup_tokens WHERE id = 1`); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_setup_tokens (id, token_hash, expires_unix) VALUES (1, $1, $2)`),
		hex.EncodeToString(sum[:]), now.Add(ttl).UnixNano()); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// ReplaceSetupToken stores the hash of token for ttl, retiring any pending
// one: the operator's way to a fresh token when the replica that logged the
// live one is gone (airlock account setup-token).
func (s *Store) ReplaceSetupToken(ctx context.Context, token string, ttl time.Duration) error {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	sum := sha256.Sum256([]byte(token))
	if _, err := tx.ExecContext(ctx, `DELETE FROM airlock_setup_tokens WHERE id = 1`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_setup_tokens (id, token_hash, expires_unix) VALUES (1, $1, $2)`),
		hex.EncodeToString(sum[:]), s.now().Add(ttl).UnixNano()); err != nil {
		return err
	}
	return tx.Commit()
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
	return expires > s.now().UnixNano() && subtle.ConstantTimeCompare([]byte(given), []byte(stored)) == 1, nil
}

// Bootstrap creates the first administrator (roles admin and approver).
// It succeeds once per database.
func (s *Store) Bootstrap(ctx context.Context, username, password string) (User, error) {
	if !ValidUsername(username) || !validPassword(password) {
		return User{}, broker.ErrAccountInvalid
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), s.cost)
	if err != nil {
		return User{}, err
	}
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.now()
	var n int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM airlock_setup`).Scan(&n); err != nil {
		return User{}, err
	}
	if n > 0 {
		return User{}, broker.ErrSetupDone
	}
	if _, err := tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_setup (id, username, done_unix) VALUES (1, $1, $2)`),
		username, now.UnixNano()); err != nil {
		// Another replica may have won the race; anything else (a lost
		// connection) is reported as it is.
		if done, checkErr := s.NeedsSetup(context.WithoutCancel(ctx)); checkErr == nil && !done {
			return User{}, broker.ErrSetupDone
		}
		return User{}, err
	}
	profile := Profile{Roles: []string{broker.RoleAdmin, broker.RoleApprover, broker.RoleBreakGlass}}
	if err := s.insert(ctx, tx, username, SourceLocal, string(hash), broker.AccountKindUser, profile, false, now); err != nil {
		return User{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM airlock_setup_tokens`); err != nil {
		return User{}, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, err
	}
	return s.Get(ctx, username)
}

func (s *Store) insert(ctx context.Context, tx *sql.Tx, username, source, hash string, kind broker.AccountKind, p Profile, mustChange bool,
	now time.Time,
) error {
	p = normalized(p)
	doc, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if _, err := s.loadAny(ctx, tx, `username = $1`, username); err == nil {
		return broker.ErrAccountExists
	} else if !errors.Is(err, broker.ErrAccountNotFound) {
		return err
	}
	if err := s.checkUnique(ctx, tx, username, p); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_users (`+userColumns+`, lark_open_id)
		VALUES ($1, $2, $3, $4, '', $5, 0, $6, 1, $7, $8, $9)`),
		username, source, kind, hash, string(doc), bit(mustChange), now.UnixNano(), now.UnixNano(), p.LarkOpenID)
	return err
}

// checkUnique refuses a Lark open_id another user holds.
func (s *Store) checkUnique(ctx context.Context, tx *sql.Tx, username string, p Profile) error {
	if p.LarkOpenID != "" {
		other, err := s.load(ctx, tx, `lark_open_id = $1`, p.LarkOpenID)
		switch {
		case err == nil && other.Username != username:
			return fmt.Errorf("%w: larkOpenId", broker.ErrAccountValueInUse)
		case err != nil && !errors.Is(err, broker.ErrAccountNotFound):
			return err
		}
	}
	return nil
}

// Create adds a local user with a temporary password they must change at
// first login.
func (s *Store) Create(ctx context.Context, username string, p Profile) (User, string, error) {
	return s.CreateUser(ctx, username, p, false)
}

// CreateUser is Create that can store the user disabled in the same
// transaction.
func (s *Store) CreateUser(ctx context.Context, username string, p Profile, disabled bool) (User, string, error) {
	if !ValidUsername(username) || !validProfile(p) {
		return User{}, "", broker.ErrAccountInvalid
	}
	temp := TemporaryPassword()
	hash, err := bcrypt.GenerateFromPassword([]byte(temp), s.cost)
	if err != nil {
		return User{}, "", err
	}
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, "", err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.insert(ctx, tx, username, SourceLocal, string(hash), broker.AccountKindUser, p, true, s.now()); err != nil {
		return User{}, "", err
	}
	if disabled {
		if _, err := tx.ExecContext(ctx, s.db.Rebind("UPDATE airlock_users SET disabled = 1 WHERE username = $1"), username); err != nil {
			return User{}, "", err
		}
	}
	if err := tx.Commit(); err != nil {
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
		return broker.ErrAccountInvalid
	case len(p.Roles) == 0:
		return fmt.Errorf("%w: a service account needs at least one tool role (declared by roles: on export rules)", broker.ErrAccountInvalid)
	case len(p.Environments) == 0:
		return fmt.Errorf("%w: a service account needs at least one environment", broker.ErrAccountInvalid)
	case p.LarkOpenID != "":
		return fmt.Errorf("%w: service accounts take no Lark open_id", broker.ErrAccountInvalid)
	}
	for _, role := range p.Roles {
		if broker.IsStaffRole(role) {
			return fmt.Errorf("%w: service accounts cannot hold the %s role", broker.ErrAccountInvalid, role)
		}
	}
	return nil
}

func (s *Store) CreateService(ctx context.Context, username string, p Profile, disabled bool) (User, error) {
	if !ValidUsername(username) {
		return User{}, broker.ErrAccountInvalid
	}
	if err := checkServiceProfile(p); err != nil {
		return User{}, err
	}
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.insert(ctx, tx, username, SourceLocal, "", broker.AccountKindService, p, false, s.now()); err != nil {
		return User{}, err
	}
	if disabled {
		if _, err := tx.ExecContext(ctx, s.db.Rebind("UPDATE airlock_users SET disabled = 1 WHERE username = $1"), username); err != nil {
			return User{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return User{}, err
	}
	return s.Get(ctx, username)
}

// Update replaces a user's profile and disabled flag. For OIDC users the
// grants (roles, tenant, environments, namespaces) come from oidc.groups at
// each login, so only the Lark open_id and disabled change.
func (s *Store) Update(ctx context.Context, username string, p Profile, disabled bool) (User, error) {
	if !validProfile(p) {
		return User{}, broker.ErrAccountInvalid
	}
	return s.mutate(ctx, username, func(r *row) error {
		if r.Kind == broker.AccountKindService {
			if err := checkServiceProfile(p); err != nil {
				return err
			}
		}
		if r.Source == SourceOIDC {
			p.Roles, p.Tenant, p.Environments, p.Namespaces = r.Roles, r.Tenant, r.Environments, r.Namespaces
		}
		if disabled && !r.Disabled {
			r.Generation++
		}
		r.AccountProfile, r.Disabled = normalized(p), disabled
		return nil
	})
}

// Delete removes credentials and keeps the subject reserved for historical plans.
func (s *Store) Delete(ctx context.Context, username string) error {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	where := `username = $1`
	if s.db.Postgres() {
		where += " FOR UPDATE"
	}
	r, err := s.load(ctx, tx, where, username)
	if err != nil {
		return err
	}
	if !r.Disabled && slices.Contains(r.Roles, broker.RoleAdmin) {
		ok, err := s.hasOtherActiveAdmin(ctx, tx, username)
		if err != nil {
			return err
		}
		if !ok {
			return broker.ErrLastAdmin
		}
	}
	result, err := tx.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_users SET deleted = 1, disabled = 1,
		password_hash = '', totp_secret = '', profile = '{}', lark_open_id = '', must_change = 0,
		generation = generation + 1, updated_unix = $1 WHERE username = $2 AND deleted = 0`), s.now().UnixNano(), username)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return broker.ErrAccountNotFound
	}
	if _, err := tx.ExecContext(ctx, s.db.Rebind("DELETE FROM airlock_api_tokens WHERE owner = $1"), username); err != nil {
		return err
	}
	return tx.Commit()
}

// mutate loads a user in a transaction, applies change and writes it back.
func (s *Store) mutate(ctx context.Context, username string, change func(*row) error) (User, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer func() { _ = tx.Rollback() }()
	where := `username = $1`
	if s.db.Postgres() {
		where += " FOR UPDATE"
	}
	r, err := s.load(ctx, tx, where, username)
	if err != nil {
		return User{}, err
	}
	wasActiveAdmin := !r.Disabled && slices.Contains(r.Roles, broker.RoleAdmin)
	if err := change(&r); err != nil {
		return User{}, err
	}
	willBeActiveAdmin := !r.Disabled && slices.Contains(r.Roles, broker.RoleAdmin)
	if wasActiveAdmin && !willBeActiveAdmin {
		ok, err := s.hasOtherActiveAdmin(ctx, tx, username)
		if err != nil {
			return User{}, err
		}
		if !ok {
			return User{}, broker.ErrLastAdmin
		}
	}
	if err := s.checkUnique(ctx, tx, username, r.AccountProfile); err != nil {
		return User{}, err
	}
	doc, err := json.Marshal(r.AccountProfile)
	if err != nil {
		return User{}, err
	}
	result, err := tx.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_users SET password_hash = $1, totp_secret = $2, profile = $3,
		lark_open_id = $4, disabled = $5, must_change = $6, generation = $7, updated_unix = $8 WHERE username = $9`),
		r.hash, r.totp, string(doc), r.LarkOpenID, bit(r.Disabled), bit(r.MustChangePassword), r.Generation,
		s.now().UnixNano(), username)
	if err != nil {
		return User{}, err
	}
	if n, err := result.RowsAffected(); err != nil {
		return User{}, err
	} else if n != 1 {
		return User{}, broker.ErrAccountNotFound
	}
	if err := tx.Commit(); err != nil {
		return User{}, err
	}
	r.TOTPEnrolled = r.totp != ""
	return r.User, nil
}

// hasOtherActiveAdmin reports whether another non-deleted, enabled account holds RoleAdmin.
//
// Two transactions each demoting a different admin would otherwise both see
// the other as active and leave none (write skew). On PostgreSQL a
// transaction-scoped advisory lock serializes every such check, and the
// second one reads after the first commits; SQLite already runs one writer
// at a time.
func (s *Store) hasOtherActiveAdmin(ctx context.Context, tx *sql.Tx, excludeUsername string) (bool, error) {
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
		if slices.Contains(p.Roles, broker.RoleAdmin) {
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
func (s *Store) CheckPassword(ctx context.Context, username, password string) (User, error) {
	dummyOnce.Do(func() { dummyHash, _ = bcrypt.GenerateFromPassword([]byte("airlock-dummy-password"), PasswordCost) })
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	r, err := s.load(ctx, s.db, `username = $1`, username)
	if err != nil && !errors.Is(err, broker.ErrAccountNotFound) {
		return User{}, err
	}
	hash := dummyHash
	usable := err == nil && r.Kind == broker.AccountKindUser && r.Source == SourceLocal && r.hash != "" && !r.Disabled
	if usable {
		hash = []byte(r.hash)
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(password)) != nil || !usable || len(password) > MaxPassword {
		return User{}, broker.ErrBadCredentials
	}
	return r.User, nil
}

// SetPassword sets a local user's password and ends their sessions.
// mustChange forces another change at the next login (temporary password).
func (s *Store) SetPassword(ctx context.Context, username, password string, mustChange bool) (User, error) {
	if !validPassword(password) {
		return User{}, broker.ErrAccountInvalid
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), s.cost)
	if err != nil {
		return User{}, err
	}
	return s.mutate(ctx, username, func(r *row) error {
		if r.Kind != broker.AccountKindUser || r.Source != SourceLocal {
			return fmt.Errorf("%w: OIDC users sign in at the identity provider", broker.ErrAccountInvalid)
		}
		r.hash, r.MustChangePassword = string(hash), mustChange
		r.Generation++
		return nil
	})
}

// ResetPassword gives a local user a new temporary password.
func (s *Store) ResetPassword(ctx context.Context, username string) (string, error) {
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

// EnrollTOTP stores a confirmed TOTP key. It refuses to overwrite one, so
// a stolen first factor cannot replace the second; an administrator resets
// it first.
func (s *Store) EnrollTOTP(ctx context.Context, username string, key []byte) error {
	stored, err := s.sealTOTP(username, key)
	if err != nil {
		return err
	}
	_, err = s.mutate(ctx, username, func(r *row) error {
		if r.Kind != broker.AccountKindUser {
			return broker.ErrAccountInvalid
		}
		if r.totp != "" {
			return broker.ErrTOTPEnrolled
		}
		r.totp = stored
		return nil
	})
	return err
}

// ResetTOTP removes a user's TOTP key and ends their sessions; they enroll
// again at the next login.
func (s *Store) ResetTOTP(ctx context.Context, username string) error {
	_, err := s.mutate(ctx, username, func(r *row) error {
		if r.Kind != broker.AccountKindUser {
			return broker.ErrAccountInvalid
		}
		r.totp = ""
		r.Generation++
		return nil
	})
	return err
}

// EndSessions ends every console session of a user (sign-out): sessions
// are stateless cookies, so only a new generation revokes a copied one.
func (s *Store) EndSessions(ctx context.Context, username string) error {
	_, err := s.mutate(ctx, username, func(r *row) error {
		if r.Kind != broker.AccountKindUser {
			return broker.ErrAccountInvalid
		}
		r.Generation++
		return nil
	})
	return err
}

// TOTPKey returns a user's TOTP key, or nil when none is enrolled.
func (s *Store) TOTPKey(ctx context.Context, username string) ([]byte, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	r, err := s.load(ctx, s.db, `username = $1`, username)
	if err != nil || r.totp == "" {
		return nil, err
	}
	if r.Disabled {
		return nil, broker.ErrAccountNotFound
	}
	return s.openTOTP(username, r.totp)
}

// CanEnrollTOTP reports whether TOTP keys can be stored (a sealer is set).
func (s *Store) CanEnrollTOTP() bool { return s.sealer != nil }

func (s *Store) sealTOTP(username string, key []byte) (string, error) {
	if len(key) < 10 {
		return "", broker.ErrAccountInvalid
	}
	if s.sealer == nil {
		return "", broker.ErrTOTPUnavailable
	}
	return s.sealer.Seal("totp:"+username, key)
}

func (s *Store) openTOTP(username, stored string) ([]byte, error) {
	if s.sealer == nil {
		return nil, errors.New("reading a TOTP key requires approval.encryptionKey")
	}
	return s.sealer.Open("totp:"+username, stored)
}

// UpsertOIDC records an SSO user at login, refreshing the grants their
// groups give them (used by their API tokens and console session). A local
// user of the same name is never taken over.
func (s *Store) UpsertOIDC(ctx context.Context, username string, grants Profile) (User, error) {
	grants.LarkOpenID = ""
	if !ValidUsername(username) || !validProfile(grants) {
		return User{}, broker.ErrAccountInvalid
	}
	// A replica that loses the insert race to another sign-in of the same
	// user updates the row the winner created.
	for range 2 {
		u, err := s.upsertOIDC(ctx, username, grants)
		if !errors.Is(err, broker.ErrAccountExists) {
			return u, err
		}
	}
	return User{}, broker.ErrAccountExists
}

func (s *Store) upsertOIDC(ctx context.Context, username string, grants Profile) (User, error) {
	u, err := s.mutate(ctx, username, func(r *row) error {
		if r.Source != SourceOIDC {
			return broker.ErrAccountSource
		}
		r.Roles, r.Tenant, r.Environments, r.Namespaces = grants.Roles, grants.Tenant, grants.Environments,
			grants.Namespaces
		r.AccountProfile = normalized(r.AccountProfile)
		return nil
	})
	if !errors.Is(err, broker.ErrAccountNotFound) {
		return u, err
	}
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer func() { _ = tx.Rollback() }()
	err = s.insert(ctx, tx, username, SourceOIDC, "", broker.AccountKindUser, grants, false, s.now())
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		// A unique-key violation from a concurrent sign-in surfaces as a
		// driver error: report it as ErrAccountExists so the caller retries.
		if _, lookErr := s.loadAny(context.WithoutCancel(ctx), s.db, `username = $1`, username); lookErr == nil {
			return User{}, broker.ErrAccountExists
		}
		return User{}, err
	}
	return s.Get(ctx, username)
}
