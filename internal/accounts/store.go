package accounts

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"airlock/internal/broker"
	"golang.org/x/crypto/bcrypt"
)

// Sealer encrypts a value bound to an ID (approval's plan-document sealer).
type Sealer interface {
	Seal(id string, plain []byte) (string, error)
	Open(id, stored string) ([]byte, error)
}

// DialectSQLite is the database/sql driver name of SQLite; any other
// dialect uses PostgreSQL placeholders.
const DialectSQLite = "sqlite"

var _ broker.AccountStore = (*Store)(nil)

// Store keeps users, TOTP keys and API tokens in the plan database.
type Store struct {
	db      *sql.DB
	dialect string
	// sealer encrypts TOTP keys at rest. Enrollment requires a key.
	sealer Sealer
	// Now is the clock (tests).
	Now func() time.Time
	// cost is the bcrypt cost (tests lower it).
	cost int
}

const (
	queryTimeout = 5 * time.Second
	bcryptCost   = 12
	// lastUsedEvery bounds how often a token's last-used time is written.
	lastUsedEvery = time.Minute
)

// Open creates the account tables in db (a database/sql handle of the
// "sqlite" or "pgx" driver). A nil sealer disables TOTP enrollment.
func Open(ctx context.Context, db *sql.DB, dialect string, sealer Sealer) (*Store, error) {
	s := &Store{db: db, dialect: dialect, sealer: sealer, cost: bcryptCost}
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS airlock_users (
			username TEXT PRIMARY KEY,
			source TEXT NOT NULL,
			kind TEXT NOT NULL CHECK (kind IN ('user', 'service')),
			password_hash TEXT NOT NULL,
			totp_secret TEXT NOT NULL,
			profile TEXT NOT NULL,
			lark_open_id TEXT NOT NULL,
			disabled BIGINT NOT NULL,
			deleted BIGINT NOT NULL DEFAULT 0,
			must_change BIGINT NOT NULL,
			generation BIGINT NOT NULL,
			created_unix BIGINT NOT NULL,
			updated_unix BIGINT NOT NULL
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS airlock_users_lark ON airlock_users (lark_open_id) WHERE lark_open_id <> ''`,
		`CREATE TABLE IF NOT EXISTS airlock_user_certs (
			common_name TEXT PRIMARY KEY,
			username TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS airlock_api_tokens (
			id TEXT PRIMARY KEY,
			owner TEXT NOT NULL,
			name TEXT NOT NULL,
			hash TEXT NOT NULL UNIQUE,
			expires_unix BIGINT NOT NULL,
			last_used_unix BIGINT NOT NULL,
			revoked_unix BIGINT NOT NULL,
			created_unix BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS airlock_api_tokens_owner ON airlock_api_tokens (owner, created_unix)`,
		// One row, inserted by the first-run setup: its primary key makes
		// setup succeed once even with several replicas racing.
		`CREATE TABLE IF NOT EXISTS airlock_setup (
			id BIGINT PRIMARY KEY,
			username TEXT NOT NULL,
			done_unix BIGINT NOT NULL
		)`,
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return nil, fmt.Errorf("accounts schema: %w", err)
		}
	}
	// Reject a database created with an older account schema at startup.
	if _, err := db.ExecContext(ctx, "SELECT kind, deleted FROM airlock_users WHERE 1=0"); err != nil {
		return nil, fmt.Errorf("accounts schema requires account kind and deletion columns: %w", err)
	}
	return s, nil
}

var placeholder = regexp.MustCompile(`\$[0-9]+`)

func (s *Store) q(query string) string {
	if s.dialect == DialectSQLite {
		return placeholder.ReplaceAllString(query, "?")
	}
	return query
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
	var r row
	var profile string
	var deleted, disabled, mustChange, created, updated int64
	err := sc.Scan(&r.Username, &r.Source, &r.Kind, &r.hash, &r.totp, &profile, &disabled, &mustChange, &r.Generation,
		&created, &updated, &deleted)
	if err != nil {
		return row{}, err
	}
	if err := json.Unmarshal([]byte(profile), &r.AccountProfile); err != nil {
		return row{}, fmt.Errorf("user %s profile: %w", r.Username, err)
	}
	r.AccountProfile = normalized(r.AccountProfile)
	r.deleted = deleted == 1
	r.Disabled, r.MustChangePassword, r.TOTPEnrolled = disabled == 1, mustChange == 1, r.totp != ""
	r.Created, r.Updated = time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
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
	r, err := scanUser(q.QueryRowContext(ctx, s.q(`SELECT `+accountColumns+` FROM airlock_users WHERE `+where), arg))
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

// ByCertCN returns the user a verified client certificate maps to.
func (s *Store) ByCertCN(ctx context.Context, cn string) (User, error) {
	if cn == "" {
		return User{}, broker.ErrAccountNotFound
	}
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	var name string
	err := s.db.QueryRowContext(ctx, s.q(`SELECT username FROM airlock_user_certs WHERE common_name = $1`), cn).
		Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, broker.ErrAccountNotFound
	}
	if err != nil {
		return User{}, err
	}
	r, err := s.load(ctx, s.db, `username = $1`, name)
	return r.User, err
}

// List returns every user, sorted by name.
func (s *Store) List(ctx context.Context) ([]User, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `SELECT `+accountColumns+` FROM airlock_users WHERE deleted = 0 ORDER BY username`)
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
	if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO airlock_setup (id, username, done_unix) VALUES (1, $1, $2)`),
		username, now.UnixNano()); err != nil {
		return User{}, broker.ErrSetupDone
	}
	profile := Profile{Roles: []string{broker.RoleAdmin, broker.RoleApprover}}
	if err := s.insert(ctx, tx, username, SourceLocal, string(hash), broker.AccountKindUser, profile, false, now); err != nil {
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
	_, err = tx.ExecContext(ctx, s.q(`INSERT INTO airlock_users (`+userColumns+`, lark_open_id)
		VALUES ($1, $2, $3, $4, '', $5, 0, $6, 1, $7, $8, $9)`),
		username, source, kind, hash, string(doc), bit(mustChange), now.UnixNano(), now.UnixNano(), p.LarkOpenID)
	if err != nil {
		return err
	}
	return s.writeCerts(ctx, tx, username, p.CertCNs)
}

// checkUnique refuses a Lark open_id or certificate CN another user holds.
func (s *Store) checkUnique(ctx context.Context, tx *sql.Tx, username string, p Profile) error {
	if p.LarkOpenID != "" {
		other, err := s.load(ctx, tx, `lark_open_id = $1`, p.LarkOpenID)
		if err == nil && other.Username != username {
			return fmt.Errorf("%w: larkOpenId", broker.ErrAccountValueInUse)
		}
	}
	for _, cn := range p.CertCNs {
		var owner string
		err := tx.QueryRowContext(ctx, s.q(`SELECT username FROM airlock_user_certs WHERE common_name = $1`), cn).
			Scan(&owner)
		if err == nil && owner != username {
			return fmt.Errorf("%w: certificate %s", broker.ErrAccountValueInUse, cn)
		}
	}
	return nil
}

func (s *Store) writeCerts(ctx context.Context, tx *sql.Tx, username string, cns []string) error {
	if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM airlock_user_certs WHERE username = $1`), username); err != nil {
		return err
	}
	for _, cn := range cns {
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO airlock_user_certs (common_name, username) VALUES ($1, $2)`),
			cn, username); err != nil {
			return fmt.Errorf("%w: certificate %s", broker.ErrAccountValueInUse, cn)
		}
	}
	return nil
}

// Create adds a local user with a temporary password they must change at
// first login.
func (s *Store) Create(ctx context.Context, username string, p Profile) (User, string, error) {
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
	case len(p.CertCNs) != 0 || p.LarkOpenID != "":
		return fmt.Errorf("%w: service accounts take no certificate CNs or Lark open_id", broker.ErrAccountInvalid)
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
		if _, err := tx.ExecContext(ctx, s.q("UPDATE airlock_users SET disabled = 1 WHERE username = $1"), username); err != nil {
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
// each login, so only certificates, the Lark open_id and disabled change.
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
	result, err := tx.ExecContext(ctx, s.q(`UPDATE airlock_users SET deleted = 1, disabled = 1,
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
	if _, err := tx.ExecContext(ctx, s.q("DELETE FROM airlock_user_certs WHERE username = $1"), username); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.q("DELETE FROM airlock_api_tokens WHERE owner = $1"), username); err != nil {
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
	if s.dialect != DialectSQLite {
		where += " FOR UPDATE"
	}
	r, err := s.load(ctx, tx, where, username)
	if err != nil {
		return User{}, err
	}
	certs := strings.Join(r.CertCNs, "\x00")
	if err := change(&r); err != nil {
		return User{}, err
	}
	if err := s.checkUnique(ctx, tx, username, r.AccountProfile); err != nil {
		return User{}, err
	}
	doc, err := json.Marshal(r.AccountProfile)
	if err != nil {
		return User{}, err
	}
	_, err = tx.ExecContext(ctx, s.q(`UPDATE airlock_users SET password_hash = $1, totp_secret = $2, profile = $3,
		lark_open_id = $4, disabled = $5, must_change = $6, generation = $7, updated_unix = $8 WHERE username = $9`),
		r.hash, r.totp, string(doc), r.LarkOpenID, bit(r.Disabled), bit(r.MustChangePassword), r.Generation,
		s.now().UnixNano(), username)
	if err != nil {
		return User{}, err
	}
	if strings.Join(r.CertCNs, "\x00") != certs {
		if err := s.writeCerts(ctx, tx, username, r.CertCNs); err != nil {
			return User{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return User{}, err
	}
	r.TOTPEnrolled = r.totp != ""
	return r.User, nil
}

var (
	dummyOnce sync.Once
	dummyHash []byte
)

// CheckPassword verifies a local user's password. Unknown, disabled and
// OIDC users fail the same way and take as long, so the answer does not
// reveal which usernames exist.
func (s *Store) CheckPassword(ctx context.Context, username, password string) (User, error) {
	dummyOnce.Do(func() { dummyHash, _ = bcrypt.GenerateFromPassword([]byte("airlock-dummy-password"), bcryptCost) })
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
	if !ValidUsername(username) {
		return User{}, broker.ErrAccountInvalid
	}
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
	grants.CertCNs, grants.LarkOpenID = nil, ""
	if err := s.insert(ctx, tx, username, SourceOIDC, "", broker.AccountKindUser, grants, false, s.now()); err != nil {
		return User{}, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, err
	}
	return s.Get(ctx, username)
}
