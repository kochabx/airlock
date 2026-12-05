package accounts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"uuid"

	"airlock/internal/broker"
)

// MaxTokenTTL caps API token lifetimes; zero means no expiry.
const MaxTokenTTL = 366 * 24 * time.Hour

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// IssueToken creates an API token for owner. The secret is returned once;
// only its SHA-256 is stored.
func (s *Store) IssueToken(ctx context.Context, owner, name string, ttl time.Duration) (Token, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 || ttl < 0 || ttl > MaxTokenTTL {
		return Token{}, "", broker.ErrAccountInvalid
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
		return Token{}, "", broker.ErrAccountNotFound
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

const tokenColumns = `id, owner, name, expires_unix, last_used_unix, revoked_unix, created_unix`

func scanToken(sc scanner) (Token, error) {
	var t Token
	var expires, used, revoked, created int64
	if err := sc.Scan(&t.ID, &t.Owner, &t.Name, &expires, &used, &revoked, &created); err != nil {
		return Token{}, err
	}
	at := func(v int64) *time.Time {
		if v == 0 {
			return nil
		}
		tm := time.Unix(0, v).UTC()
		return &tm
	}
	t.Expires, t.LastUsed, t.Revoked, t.Created = at(expires), at(used), at(revoked), time.Unix(0, created).UTC()
	return t, nil
}

// Tokens lists API tokens, newest first: owner's, or everyone's when owner
// is empty.
func (s *Store) Tokens(ctx context.Context, owner string) ([]Token, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	query, args := `SELECT `+tokenColumns+` FROM airlock_api_tokens ORDER BY created_unix DESC`, []any{}
	if owner != "" {
		query = `SELECT ` + tokenColumns + ` FROM airlock_api_tokens WHERE owner = $1 ORDER BY created_unix DESC`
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
func (s *Store) RevokeToken(ctx context.Context, id, owner string) (Token, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	t, err := scanToken(s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT `+tokenColumns+` FROM airlock_api_tokens WHERE id = $1`), id))
	if errors.Is(err, sql.ErrNoRows) || err == nil && owner != "" && t.Owner != owner {
		return Token{}, broker.ErrAccountNotFound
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
func (s *Store) DeleteToken(ctx context.Context, id, owner string) error {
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
		return broker.ErrAccountNotFound
	}
	return nil
}

// Authenticate resolves an API token to its active owner.
func (s *Store) Authenticate(ctx context.Context, raw string) (User, Token, error) {
	if !strings.HasPrefix(raw, TokenPrefix) || len(raw) > 128 {
		return User{}, Token{}, broker.ErrAPITokenInvalid
	}
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	t, err := scanToken(s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT `+tokenColumns+` FROM airlock_api_tokens WHERE hash = $1`),
		hashToken(raw)))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, Token{}, broker.ErrAPITokenInvalid
	}
	if err != nil {
		return User{}, Token{}, err
	}
	now := s.now()
	if !t.Active(now) {
		return User{}, Token{}, broker.ErrAPITokenInvalid
	}
	r, err := s.load(ctx, s.db, `username = $1`, t.Owner)
	if errors.Is(err, broker.ErrAccountNotFound) || err == nil && r.Disabled {
		return User{}, Token{}, broker.ErrAPITokenInvalid
	}
	if err != nil {
		return User{}, Token{}, err
	}
	if t.LastUsed == nil || now.Sub(*t.LastUsed) > lastUsedEvery {
		_, _ = s.db.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_api_tokens SET last_used_unix = $1 WHERE id = $2`),
			now.UnixNano(), t.ID)
	}
	return r.User, t, nil
}

// TokenAuth authenticates bearer API tokens as their owner. The agent name
// is the token's name, so audit records show which tool or agent called.
type TokenAuth struct{ Store *Store }

func (a TokenAuth) Authenticate(ctx context.Context, raw string, _ map[string]string) (broker.Principal, error) {
	u, t, err := a.Store.Authenticate(ctx, raw)
	if err != nil {
		return broker.Principal{}, err
	}
	return u.Principal(t.Name), nil
}

// CertAuth maps a verified client certificate common name to the user
// that registered it (mTLS agents).
type CertAuth struct{ Store *Store }

func (a CertAuth) Authenticate(ctx context.Context, _ string, md map[string]string) (broker.Principal, error) {
	cn := md["tls_common_name"]
	u, err := a.Store.ByCertCN(ctx, cn)
	if err != nil || u.Disabled {
		return broker.Principal{}, broker.ErrAPITokenInvalid
	}
	return u.Principal(cn), nil
}
