package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

var (
	_ iam.AccountAuthenticator = (*AccountStore)(nil)
	_ iam.AccountDirectory     = (*AccountStore)(nil)
	_ iam.AccountBootstrap     = (*AccountStore)(nil)
	_ iam.AccountSecurity      = (*AccountStore)(nil)
	_ iam.TokenManager         = (*AccountStore)(nil)
	_ iam.AccountStore         = (*AccountStore)(nil)
)

// AccountStore keeps users, TOTP keys and API tokens in the plan database.
type AccountStore struct {
	db *sqldb.DB
	// sealer encrypts TOTP keys at rest. Enrollment requires a key.
	sealer broker.Sealer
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
	lastUsedEvery = 5 * time.Minute
	// MaxList bounds one account or token listing.
	MaxList = 5000
)

// OpenAccounts opens the account tables in db, migrating the schema first. A nil sealer disables TOTP
// enrollment.
func OpenAccounts(ctx context.Context, db *sqldb.DB, sealer broker.Sealer) (*AccountStore, error) {
	s := &AccountStore{db: db, sealer: normalizeSealer(sealer), cost: PasswordCost}
	if err := Migrate(ctx, db); err != nil {
		return nil, fmt.Errorf("accounts schema: %w", err)
	}
	return s, nil
}

func (s *AccountStore) now() time.Time {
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

func scanUser(sc sqldb.RowScanner) (row, error) {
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
	var stored struct {
		iam.AccountProfile
		LegacyEnvironments []string `json:"environments"`
	}
	if err := json.Unmarshal([]byte(raw.profile), &stored); err != nil {
		return row{}, fmt.Errorf("user %s profile: %w", r.Username, err)
	}
	r.AccountProfile = normalized(stored.AccountProfile)
	r.deleted = raw.deleted == 1
	// A constrained legacy account must be explicitly reauthorized with scopes.
	legacyRestricted := len(stored.LegacyEnvironments) > 0 && !slices.Contains(stored.LegacyEnvironments, "*")
	r.Disabled, r.MustChangePassword, r.TOTPEnrolled = raw.disabled == 1 || legacyRestricted, raw.mustChange == 1, r.totp != ""
	r.Created, r.Updated = sqldb.FromUnixNano(raw.created), sqldb.FromUnixNano(raw.updated)
	return r, nil
}

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// load reads one live account; a deleted account is iam.ErrAccountNotFound.
func (s *AccountStore) load(ctx context.Context, q rowQuerier, where string, arg any) (row, error) {
	r, err := s.loadAny(ctx, q, where, arg)
	if err == nil && r.deleted {
		return row{}, iam.ErrAccountNotFound
	}
	return r, err
}

// loadAny reads one account even if deleted. Only the name check on insert
// uses it: a deleted account's name stays reserved for its historical plans.
func (s *AccountStore) loadAny(ctx context.Context, q rowQuerier, where string, arg any) (row, error) {
	r, err := scanUser(q.QueryRowContext(ctx, s.db.Rebind(`SELECT `+accountColumns+` FROM airlock_users WHERE `+where), arg))
	if errors.Is(err, sql.ErrNoRows) {
		return row{}, iam.ErrAccountNotFound
	}
	return r, err
}
