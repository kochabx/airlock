package sqlstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"github.com/kochabx/airlock/internal/storage/sqldb"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

// MaxTokenTTL caps API token lifetimes; zero means no expiry.
const MaxTokenTTL = 366 * 24 * time.Hour

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// IssueToken creates an API token for owner. The secret is returned once;
// only its SHA-256 is stored.
func (s *AccountStore) IssueToken(ctx context.Context, owner, name string, ttl time.Duration) (Token, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 || ttl < 0 || ttl > MaxTokenTTL {
		return Token{}, "", iam.ErrAccountInvalid
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return Token{}, "", err
	}
	secret := TokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	now := s.now()
	t := Token{ID: uuid.NewV7().String(), Owner: owner, Name: name, Created: now.UTC()}
	expires := int64(0)
	if ttl > 0 {
		e := now.Add(ttl).UTC()
		t.Expires, expires = &e, e.UnixNano()
	}
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	// Serialize issuance with deletion of the owner on PostgreSQL.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Token{}, "", err
	}
	defer func() { _ = tx.Rollback() }()
	where := "username = $1"
	if s.db.Postgres() {
		where += " FOR UPDATE"
	}
	account, err := s.load(ctx, tx, where, owner)
	if err != nil {
		return Token{}, "", err
	}
	if account.Disabled {
		return Token{}, "", iam.ErrAccountNotFound
	}
	_, err = tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_api_tokens
		(id, owner, name, hash, expires_unix, last_used_unix, revoked_unix, created_unix)
		VALUES ($1, $2, $3, $4, $5, 0, 0, $6)`), t.ID, owner, name, hashToken(secret), expires, now.UnixNano())
	if err != nil {
		return Token{}, "", err
	}
	if err := tx.Commit(); err != nil {
		return Token{}, "", err
	}
	return t, secret, nil
}

//nolint:gosec // G101: SQL column list, not a credential
const tokenColumns = `id, owner, name, expires_unix, last_used_unix, revoked_unix, created_unix`

// tokenOwnerColumns reads a token and its owner's account in one row.
//
//nolint:gosec // G101: SQL column list, not a credential
const tokenOwnerColumns = `t.id, t.owner, t.name, t.expires_unix, t.last_used_unix, t.revoked_unix, t.created_unix,
	u.username, u.source, u.kind, u.password_hash, u.totp_secret, u.profile, u.disabled, u.must_change,
	u.generation, u.created_unix, u.updated_unix, u.deleted`

// scanTokenOwner splits a tokenOwnerColumns row into the token and account.
func scanTokenOwner(sc sqldb.RowScanner) (Token, row, error) {
	var t Token
	var expires, used, revoked, created int64
	var raw rawRow
	owner := raw.targets()
	targets := append([]any{&t.ID, &t.Owner, &t.Name, &expires, &used, &revoked, &created}, owner[:]...)
	if err := sc.Scan(targets...); err != nil {
		return Token{}, row{}, err
	}
	r, err := raw.row()
	if err != nil {
		return Token{}, row{}, err
	}
	t.Expires, t.LastUsed, t.Revoked = unixOrNil(expires), unixOrNil(used), unixOrNil(revoked)
	t.Created = time.Unix(0, created).UTC()
	return t, r, nil
}

func unixOrNil(v int64) *time.Time {
	if v == 0 {
		return nil
	}
	tm := time.Unix(0, v).UTC()
	return &tm
}

func scanToken(sc sqldb.RowScanner) (Token, error) {
	var t Token
	var expires, used, revoked, created int64
	if err := sc.Scan(&t.ID, &t.Owner, &t.Name, &expires, &used, &revoked, &created); err != nil {
		return Token{}, err
	}
	t.Expires, t.LastUsed, t.Revoked = unixOrNil(expires), unixOrNil(used), unixOrNil(revoked)
	t.Created = time.Unix(0, created).UTC()
	return t, nil
}

// Tokens lists API tokens, newest first: owner's, or everyone's when owner
// is empty.
func (s *AccountStore) Tokens(ctx context.Context, owner string) ([]Token, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	limit := " LIMIT " + strconv.Itoa(MaxList)
	query, args := `SELECT `+tokenColumns+` FROM airlock_api_tokens ORDER BY created_unix DESC`+limit, []any{}
	if owner != "" {
		query = `SELECT ` + tokenColumns + ` FROM airlock_api_tokens WHERE owner = $1 ORDER BY created_unix DESC` + limit
		args = append(args, owner)
	}
	rows, err := s.db.QueryContext(ctx, s.db.Rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tokens := []Token{}
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

// RevokeToken ends a token. With owner set, only that owner's token
// matches (self-service); an empty owner is the administrator's view.
func (s *AccountStore) RevokeToken(ctx context.Context, id, owner string) (Token, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	t, err := scanToken(s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT `+tokenColumns+` FROM airlock_api_tokens WHERE id = $1`), id))
	if errors.Is(err, sql.ErrNoRows) || err == nil && owner != "" && t.Owner != owner {
		return Token{}, iam.ErrAccountNotFound
	}
	if err != nil {
		return Token{}, err
	}
	if t.Revoked == nil {
		now := s.now().UTC()
		if _, err := s.db.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_api_tokens SET revoked_unix = $1 WHERE id = $2 AND revoked_unix = 0`),
			now.UnixNano(), id); err != nil {
			return Token{}, err
		}
		t.Revoked = &now
	}
	return t, nil
}

// DeleteToken removes the credential and its metadata.
func (s *AccountStore) DeleteToken(ctx context.Context, id, owner string) error {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	result, err := s.db.ExecContext(ctx, s.db.Rebind("DELETE FROM airlock_api_tokens WHERE id = $1 AND ($2 = '' OR owner = $3)"), id, owner, owner)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return iam.ErrAccountNotFound
	}
	return nil
}

// Authenticate resolves an API token to its active owner.
func (s *AccountStore) Authenticate(ctx context.Context, raw string) (User, Token, error) {
	if !strings.HasPrefix(raw, TokenPrefix) || len(raw) > 128 {
		return User{}, Token{}, iam.ErrAPITokenInvalid
	}
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	// One query reads the token and its owner.
	t, r, err := scanTokenOwner(s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT `+tokenOwnerColumns+`
		FROM airlock_api_tokens t JOIN airlock_users u ON u.username = t.owner WHERE t.hash = $1`), hashToken(raw)))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, Token{}, iam.ErrAPITokenInvalid
	}
	if err != nil {
		return User{}, Token{}, err
	}
	now := s.now()
	if !t.Active(now) || r.deleted || r.Disabled {
		return User{}, Token{}, iam.ErrAPITokenInvalid
	}
	if t.LastUsed == nil || now.Sub(*t.LastUsed) > lastUsedEvery {
		_, _ = s.db.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_api_tokens SET last_used_unix = $1 WHERE id = $2`),
			now.UnixNano(), t.ID)
	}
	return r.User, t, nil
}

// TokenAuth authenticates bearer API tokens as their owner. The agent name
// is the token's name, so audit records show which tool or agent called.
type TokenAuth struct{ Store iam.AccountStore }

func (a TokenAuth) Authenticate(ctx context.Context, raw string, _ map[string]string) (broker.Principal, error) {
	u, t, err := a.Store.Authenticate(ctx, raw)
	if err != nil {
		return broker.Principal{}, err
	}
	return u.Principal(t.Name), nil
}
