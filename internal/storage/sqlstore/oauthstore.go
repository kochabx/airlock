package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/kochabx/airlock/internal/broker/iam"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

var _ iam.OAuthStore = (*OAuthStore)(nil)

// OAuthStore implements iam.OAuthStore on SQLite or PostgreSQL.
type OAuthStore struct{ db *sqldb.DB }

// OpenOAuth migrates the schema and returns the store.
func OpenOAuth(ctx context.Context, db *sqldb.DB) (*OAuthStore, error) {
	if err := Migrate(ctx, db); err != nil {
		return nil, fmt.Errorf("oauth schema: %w", err)
	}
	return &OAuthStore{db: db}, nil
}

func oauthTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, storeTimeout)
}

// SaveClient inserts or replaces a client.
func (s *OAuthStore) SaveClient(ctx context.Context, c iam.OAuthClient) error {
	ctx, cancel := oauthTimeout(ctx)
	defer cancel()
	return s.saveClient(ctx, s.db, c)
}

// SaveClientLimited serializes the capacity check and upsert across replicas.
func (s *OAuthStore) SaveClientLimited(ctx context.Context, c iam.OAuthClient, maxClients int) error {
	ctx, cancel := oauthTimeout(ctx)
	defer cancel()
	return s.db.WithTx(ctx, func(tx *sql.Tx) error {
		if s.db.Postgres() {
			if _, err := tx.ExecContext(ctx, "LOCK TABLE airlock_oauth_clients IN SHARE ROW EXCLUSIVE MODE"); err != nil {
				return err
			}
		}
		var full bool
		if err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT
			(SELECT COUNT(*) FROM airlock_oauth_clients WHERE kind IN ($1, $2)) >= $3
			AND NOT EXISTS (SELECT 1 FROM airlock_oauth_clients WHERE id = $4)`),
			iam.OAuthClientDCR, iam.OAuthClientCIMD, maxClients, c.ID).Scan(&full); err != nil {
			return err
		}
		if full {
			return iam.ErrOAuthClientLimit
		}
		return s.saveClient(ctx, tx, c)
	})
}

func (s *OAuthStore) saveClient(ctx context.Context, exec sqldb.Execer, c iam.OAuthClient) error {
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return err
	}
	_, err = exec.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_oauth_clients
		(id, kind, name, redirect_uris, created_unix, last_used_unix, fetched_unix) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, redirect_uris = excluded.redirect_uris, fetched_unix = excluded.fetched_unix`),
		c.ID, c.Kind, c.Name, string(uris), sqldb.UnixNano(c.Created), sqldb.UnixNano(c.LastUsed), sqldb.UnixNano(c.Fetched))
	return err
}

// Client returns a client by ID.
func (s *OAuthStore) Client(ctx context.Context, id string) (iam.OAuthClient, error) {
	ctx, cancel := oauthTimeout(ctx)
	defer cancel()
	var c iam.OAuthClient
	var uris string
	var created, used, fetched int64
	err := s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT id, kind, name, redirect_uris, created_unix, last_used_unix, fetched_unix
		FROM airlock_oauth_clients WHERE id = $1`), id).Scan(&c.ID, &c.Kind, &c.Name, &uris, &created, &used, &fetched)
	if errors.Is(err, sql.ErrNoRows) {
		return c, iam.ErrOAuthNotFound
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal([]byte(uris), &c.RedirectURIs); err != nil {
		return c, err
	}
	c.Created, c.LastUsed, c.Fetched = sqldb.FromUnixNano(created), sqldb.FromUnixNano(used), sqldb.FromUnixNano(fetched)
	return c, nil
}

// TouchClient records that a client was used.
func (s *OAuthStore) TouchClient(ctx context.Context, id string, at time.Time) error {
	ctx, cancel := oauthTimeout(ctx)
	defer cancel()
	_, err := s.db.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_oauth_clients SET last_used_unix = $1 WHERE id = $2`), sqldb.UnixNano(at), id)
	return err
}

// CountClients counts dynamic clients: registered and metadata-document
// ones, which both arrive unauthenticated.
func (s *OAuthStore) CountClients(ctx context.Context) (int, error) {
	ctx, cancel := oauthTimeout(ctx)
	defer cancel()
	var n int
	err := s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT COUNT(*) FROM airlock_oauth_clients WHERE kind IN ($1, $2)`),
		iam.OAuthClientDCR, iam.OAuthClientCIMD).Scan(&n)
	return n, err
}

const oauthPruneBatch = 5000

// PruneClients removes idle registered clients without a live
// authorization, and expired codes, refresh tokens and families.
func (s *OAuthStore) PruneClients(ctx context.Context, idleBefore, now time.Time) (int, error) {
	ctx, cancel := oauthTimeout(ctx)
	defer cancel()
	for _, q := range []string{
		`DELETE FROM airlock_oauth_codes WHERE hash IN (SELECT hash FROM airlock_oauth_codes WHERE expires_unix < $1 LIMIT 5000)`,
		`DELETE FROM airlock_oauth_refresh WHERE hash IN (SELECT hash FROM airlock_oauth_refresh WHERE expires_unix < $1 LIMIT 5000)`,
		`DELETE FROM airlock_oauth_families WHERE id IN (SELECT id FROM airlock_oauth_families WHERE expires_unix < $1 LIMIT 5000)`,
	} {
		rebound := s.db.Rebind(q)
		for {
			res, err := s.db.ExecContext(ctx, rebound, sqldb.UnixNano(now))
			if err != nil {
				return 0, err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return 0, err
			}
			if n < oauthPruneBatch || ctx.Err() != nil {
				break
			}
		}
	}
	rebound := s.db.Rebind(`DELETE FROM airlock_oauth_clients WHERE id IN (
		SELECT id FROM airlock_oauth_clients
		WHERE kind IN ($1, $2) AND last_used_unix < $3
			AND NOT EXISTS (SELECT 1 FROM airlock_oauth_families f WHERE f.client_id = airlock_oauth_clients.id AND f.revoked_unix = 0)
		LIMIT 5000
	)`)
	total := 0
	for {
		res, err := s.db.ExecContext(ctx, rebound, iam.OAuthClientDCR, iam.OAuthClientCIMD, sqldb.UnixNano(idleBefore))
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += int(n)
		if n < oauthPruneBatch || ctx.Err() != nil {
			break
		}
	}
	return total, nil
}

// codeDocument is the stored part of a code beyond its hash and expiry.
type codeDocument struct {
	ClientID    string `json:"clientId"`
	Subject     string `json:"subject"`
	RedirectURI string `json:"redirectUri"`
	Challenge   string `json:"challenge"`
	Resource    string `json:"resource"`
	Scope       string `json:"scope"`
	Generation  int64  `json:"generation"`
}

// SaveCode stores a new code.
func (s *OAuthStore) SaveCode(ctx context.Context, c iam.OAuthCode) error {
	ctx, cancel := oauthTimeout(ctx)
	defer cancel()
	doc, err := json.Marshal(codeDocument{
		ClientID: c.ClientID, Subject: c.Subject, RedirectURI: c.RedirectURI, Challenge: c.Challenge,
		Resource: c.Resource, Scope: c.Scope, Generation: c.Generation,
	})
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_oauth_codes (hash, expires_unix, document) VALUES ($1, $2, $3)`),
		c.Hash, sqldb.UnixNano(c.Expires), string(doc))
	return err
}

// TakeCode deletes the code and returns it if it was live. The DELETE
// decides: of two concurrent takes, only one removes the row.
func (s *OAuthStore) TakeCode(ctx context.Context, hash string, now time.Time) (iam.OAuthCode, error) {
	ctx, cancel := oauthTimeout(ctx)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return iam.OAuthCode{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var expires int64
	var raw string
	err = tx.QueryRowContext(ctx, s.db.Rebind(`SELECT expires_unix, document FROM airlock_oauth_codes WHERE hash = $1`), hash).Scan(&expires, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return iam.OAuthCode{}, iam.ErrOAuthNotFound
	}
	if err != nil {
		return iam.OAuthCode{}, err
	}
	res, err := tx.ExecContext(ctx, s.db.Rebind(`DELETE FROM airlock_oauth_codes WHERE hash = $1`), hash)
	if err != nil {
		return iam.OAuthCode{}, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return iam.OAuthCode{}, iam.ErrOAuthNotFound
	}
	if err := tx.Commit(); err != nil {
		return iam.OAuthCode{}, err
	}
	if sqldb.FromUnixNano(expires).Before(now) {
		return iam.OAuthCode{}, iam.ErrOAuthNotFound
	}
	var doc codeDocument
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return iam.OAuthCode{}, err
	}
	return iam.OAuthCode{
		Hash: hash, ClientID: doc.ClientID, Subject: doc.Subject, RedirectURI: doc.RedirectURI, Challenge: doc.Challenge,
		Resource: doc.Resource, Scope: doc.Scope, Generation: doc.Generation, Expires: sqldb.FromUnixNano(expires),
	}, nil
}

// StartFamily records an authorization and its first refresh token.
func (s *OAuthStore) StartFamily(ctx context.Context, f iam.OAuthFamily, first iam.OAuthRefresh) error {
	ctx, cancel := oauthTimeout(ctx)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_oauth_families
		(id, client_id, subject, resource, scope, generation, created_unix, last_used_unix, expires_unix, revoked_unix)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 0)`),
		f.ID, f.ClientID, f.Subject, f.Resource, f.Scope, f.Generation, sqldb.UnixNano(f.Created),
		sqldb.UnixNano(f.Created), sqldb.UnixNano(f.Expires)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_oauth_refresh (hash, family, used_unix, expires_unix) VALUES ($1, $2, 0, $3)`),
		first.Hash, f.ID, sqldb.UnixNano(first.Expires)); err != nil {
		return err
	}
	return tx.Commit()
}

const familyColumns = `f.id, f.client_id, COALESCE(c.name, ''), f.subject, f.resource, f.scope, f.generation,
	f.created_unix, f.last_used_unix, f.expires_unix, f.revoked_unix`

const familyFrom = ` FROM airlock_oauth_families f LEFT JOIN airlock_oauth_clients c ON c.id = f.client_id`

func scanFamily(sc sqldb.RowScanner) (iam.OAuthFamily, error) {
	var f iam.OAuthFamily
	var created, used, expires, revoked int64
	if err := sc.Scan(&f.ID, &f.ClientID, &f.ClientName, &f.Subject, &f.Resource, &f.Scope, &f.Generation,
		&created, &used, &expires, &revoked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return f, iam.ErrOAuthNotFound
		}
		return f, err
	}
	f.Created, f.LastUsed, f.Expires = sqldb.FromUnixNano(created), sqldb.FromUnixNano(used), sqldb.FromUnixNano(expires)
	if revoked != 0 {
		t := sqldb.FromUnixNano(revoked)
		f.Revoked = &t
	}
	return f, nil
}

// Rotate spends a refresh token and issues its successor in one
// transaction. Spending is a conditional UPDATE, so of two concurrent uses
// exactly one wins; the loser, like any later use, is a replay and revokes
// the family. An expired token, or one of a revoked or expired family, is
// not found. A database error is returned as is and never revokes.
func (s *OAuthStore) Rotate(ctx context.Context, hash string, next iam.OAuthRefresh, now time.Time) (iam.OAuthFamily, error) {
	ctx, cancel := oauthTimeout(ctx)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return iam.OAuthFamily{}, err
	}
	defer func() { _ = tx.Rollback() }()
	family, err := scanFamily(tx.QueryRowContext(ctx, s.db.Rebind(`SELECT `+familyColumns+familyFrom+`
		JOIN airlock_oauth_refresh r ON r.family = f.id
		WHERE r.hash = $1 AND r.expires_unix > $2 AND f.revoked_unix = 0 AND f.expires_unix > $3`),
		hash, sqldb.UnixNano(now), sqldb.UnixNano(now)))
	if err != nil {
		return family, err
	}
	res, err := tx.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_oauth_refresh SET used_unix = $1 WHERE hash = $2 AND used_unix = 0`),
		sqldb.UnixNano(now), hash)
	if err != nil {
		return family, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return family, err
	}
	if n == 0 {
		// Already spent: a confirmed replay.
		if _, err := tx.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_oauth_families SET revoked_unix = $1
			WHERE id = $2 AND revoked_unix = 0`), sqldb.UnixNano(now), family.ID); err != nil {
			return family, err
		}
		if err := tx.Commit(); err != nil {
			return family, err
		}
		return family, iam.ErrOAuthReplay
	}
	if _, err := tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_oauth_refresh (hash, family, used_unix, expires_unix) VALUES ($1, $2, 0, $3)`),
		next.Hash, family.ID, sqldb.UnixNano(next.Expires)); err != nil {
		return family, err
	}
	if _, err := tx.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_oauth_families SET last_used_unix = $1 WHERE id = $2`),
		sqldb.UnixNano(now), family.ID); err != nil {
		return family, err
	}
	if err := tx.Commit(); err != nil {
		return family, err
	}
	family.LastUsed = now
	return family, nil
}

// Family returns a family by ID.
func (s *OAuthStore) Family(ctx context.Context, id string) (iam.OAuthFamily, error) {
	ctx, cancel := oauthTimeout(ctx)
	defer cancel()
	return scanFamily(s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT `+familyColumns+familyFrom+` WHERE f.id = $1`), id))
}

// FamilyOf returns the family of a refresh token.
func (s *OAuthStore) FamilyOf(ctx context.Context, hash string) (iam.OAuthFamily, error) {
	ctx, cancel := oauthTimeout(ctx)
	defer cancel()
	return scanFamily(s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT `+familyColumns+familyFrom+`
		JOIN airlock_oauth_refresh r ON r.family = f.id WHERE r.hash = $1`), hash))
}

// RevokeFamily ends a family and deletes its refresh tokens' validity.
func (s *OAuthStore) RevokeFamily(ctx context.Context, id, subject string, now time.Time) error {
	ctx, cancel := oauthTimeout(ctx)
	defer cancel()
	res, err := s.db.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_oauth_families SET revoked_unix = $1
		WHERE id = $2 AND revoked_unix = 0 AND ($3 = '' OR subject = $4)`), sqldb.UnixNano(now), id, subject, subject)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		f, getErr := s.Family(ctx, id)
		if getErr != nil || (subject != "" && f.Subject != subject) {
			return iam.ErrOAuthNotFound
		}
	}
	return nil
}

// Families lists a subject's live authorizations.
func (s *OAuthStore) Families(ctx context.Context, subject string, now time.Time) ([]iam.OAuthFamily, error) {
	ctx, cancel := oauthTimeout(ctx)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, s.db.Rebind(`SELECT `+familyColumns+familyFrom+`
		WHERE f.subject = $1 AND f.revoked_unix = 0 AND f.expires_unix > $2 ORDER BY f.created_unix DESC LIMIT 200`), subject, sqldb.UnixNano(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []iam.OAuthFamily{}
	for rows.Next() {
		f, err := scanFamily(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}
