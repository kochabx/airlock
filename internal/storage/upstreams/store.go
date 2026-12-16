// Package upstreams persists dynamically installed MCP upstreams,
// their encrypted multi-key credentials, and configuration history.
package upstreams

import (
	"context"
	"database/sql"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/storage/schema"
	"github.com/kochabx/airlock/internal/storage/seal"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

const (
	queryTimeout   = 5 * time.Second
	maxHistoryKeep = 3
	secretAADPref  = "upstream-secret:"
)

// Store manages airlock_upstreams, airlock_upstream_secrets, and airlock_upstream_history.
type Store struct {
	db     *sqldb.DB
	sealer *seal.Sealer
	Clock  func() time.Time
}

// Open migrates the database and returns an upstreams Store.
func Open(ctx context.Context, db *sqldb.DB, sealer *seal.Sealer) (*Store, error) {
	if err := schema.Migrate(ctx, db); err != nil {
		return nil, err
	}
	return &Store{db: db, sealer: sealer}, nil
}

func (s *Store) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now().UTC()
}

// HasEncryption reports whether a sealer is configured for inline secrets.
func (s *Store) HasEncryption() bool { return s.sealer != nil }

// Revision returns the monotonic revision counter for dynamic upstreams.
func (s *Store) Revision(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	return schema.ReadRevision(ctx, s.db, "upstreams")
}

// List returns all dynamic upstream records without decrypting secrets.
func (s *Store) List(ctx context.Context) ([]broker.UpstreamRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `
		SELECT u.name, u.enabled, u.version, u.image_digest, u.upstream_json, u.rules_json,
		       u.created_by, u.updated_by, u.created_unix, u.updated_unix,
		       COALESCE(sc.secret_keys, '[]'), COALESCE(sc.version, 0), COALESCE(sc.updated_unix, 0)
		FROM airlock_upstreams u
		LEFT JOIN airlock_upstream_secrets sc ON sc.name = u.name
		ORDER BY u.name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []broker.UpstreamRecord{}
	for rows.Next() {
		rec, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// Get returns one dynamic upstream record by name without decrypting secrets.
func (s *Store) Get(ctx context.Context, name string) (broker.UpstreamRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	row := s.db.QueryRowContext(ctx, s.db.Rebind(`
		SELECT u.name, u.enabled, u.version, u.image_digest, u.upstream_json, u.rules_json,
		       u.created_by, u.updated_by, u.created_unix, u.updated_unix,
		       COALESCE(sc.secret_keys, '[]'), COALESCE(sc.version, 0), COALESCE(sc.updated_unix, 0)
		FROM airlock_upstreams u
		LEFT JOIN airlock_upstream_secrets sc ON sc.name = u.name
		WHERE u.name = $1`), name)
	rec, err := scanRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return broker.UpstreamRecord{}, broker.ErrUpstreamNotFound
	}
	return rec, err
}

// Create inserts a new dynamic upstream, optionally seals its KV secrets, records
// initial history, and increments the upstreams revision.
func (s *Store) Create(
	ctx context.Context,
	rec broker.UpstreamRecord,
	secretKV map[string]string,
	actor string,
	maxUpstreams int,
) (broker.UpstreamRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if s.db.Postgres() {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('airlock_upstreams_create'))`); err != nil {
			return broker.UpstreamRecord{}, err
		}
	}
	if maxUpstreams > 0 {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM airlock_upstreams`).Scan(&count); err != nil {
			return broker.UpstreamRecord{}, err
		}
		if count >= maxUpstreams {
			return broker.UpstreamRecord{}, broker.ErrUpstreamLimitReached
		}
	}
	var existing int
	if err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT COUNT(*) FROM airlock_upstreams WHERE name = $1`), rec.Name).Scan(&existing); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if existing > 0 {
		return broker.UpstreamRecord{}, broker.ErrUpstreamConflict
	}
	nowUnix := s.now().Unix()
	enabled := int64(0)
	if rec.Enabled {
		enabled = 1
	}
	rulesJSON := rec.Rules
	if len(rulesJSON) == 0 {
		rulesJSON = jsontext.Value("[]")
	}
	if _, err := tx.ExecContext(ctx, s.db.Rebind(`
		INSERT INTO airlock_upstreams
		(name, enabled, version, image_digest, upstream_json, rules_json, created_by, updated_by, created_unix, updated_unix)
		VALUES ($1, $2, 1, $3, $4, $5, $6, $6, $7, $7)`),
		rec.Name, enabled, rec.ImageDigest, string(rec.Upstream), string(rulesJSON), actor, nowUnix); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if len(secretKV) > 0 {
		if err := s.writeSecretTx(ctx, tx, rec.Name, secretKV, 1, actor, nowUnix); err != nil {
			return broker.UpstreamRecord{}, err
		}
	}
	if err := s.insertHistoryTx(ctx, tx, rec.Name, 1, rec.ImageDigest, rec.Upstream, rulesJSON, actor, nowUnix); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if err := bumpRevisionTx(ctx, tx, s.db); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return broker.UpstreamRecord{}, err
	}
	return s.Get(ctx, rec.Name)
}

// Update performs a CAS update on the upstream record and applies partial KV secret updates.
func (s *Store) Update(
	ctx context.Context,
	rec broker.UpstreamRecord,
	expectedVersion int64,
	secretAction broker.UpstreamSecretAction,
	secretUpdates map[string]string,
	secretDeletes []string,
	actor string,
) (broker.UpstreamRecord, error) {
	return s.update(ctx, rec, expectedVersion, secretAction, secretUpdates, secretDeletes, actor, false)
}

// UpdateImage replaces the digest even when empty, scheduling image resolution.
func (s *Store) UpdateImage(
	ctx context.Context,
	rec broker.UpstreamRecord,
	expectedVersion int64,
	secretAction broker.UpstreamSecretAction,
	secretUpdates map[string]string,
	secretDeletes []string,
	actor string,
) (broker.UpstreamRecord, error) {
	return s.update(ctx, rec, expectedVersion, secretAction, secretUpdates, secretDeletes, actor, true)
}

func (s *Store) update(
	ctx context.Context,
	rec broker.UpstreamRecord,
	expectedVersion int64,
	secretAction broker.UpstreamSecretAction,
	secretUpdates map[string]string,
	secretDeletes []string,
	actor string,
	replaceDigest bool,
) (broker.UpstreamRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var curVersion int64
	var curDigest string
	err = tx.QueryRowContext(ctx, s.db.Rebind(`SELECT version, image_digest FROM airlock_upstreams WHERE name = $1`), rec.Name).Scan(&curVersion, &curDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return broker.UpstreamRecord{}, broker.ErrUpstreamNotFound
	}
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	if curVersion != expectedVersion {
		return broker.UpstreamRecord{}, broker.ErrUpstreamConflict
	}

	nextVersion := curVersion + 1
	nowUnix := s.now().Unix()
	enabled := int64(0)
	if rec.Enabled {
		enabled = 1
	}
	rulesJSON := rec.Rules
	if len(rulesJSON) == 0 {
		rulesJSON = jsontext.Value("[]")
	}
	digest := rec.ImageDigest
	if digest == "" && !replaceDigest {
		digest = curDigest
	}
	res, err := tx.ExecContext(ctx, s.db.Rebind(`
		UPDATE airlock_upstreams
		SET enabled = $1, version = $2, image_digest = $3, upstream_json = $4, rules_json = $5, updated_by = $6, updated_unix = $7
		WHERE name = $8 AND version = $9`),
		enabled, nextVersion, digest, string(rec.Upstream), string(rulesJSON), actor, nowUnix, rec.Name, expectedVersion)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	if affected == 0 {
		return broker.UpstreamRecord{}, broker.ErrUpstreamConflict
	}

	if err := s.applySecretActionTx(ctx, tx, rec.Name, secretAction, secretUpdates, secretDeletes, actor, nowUnix); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if err := s.insertHistoryTx(ctx, tx, rec.Name, nextVersion, digest, rec.Upstream, rulesJSON, actor, nowUnix); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if err := bumpRevisionTx(ctx, tx, s.db); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return broker.UpstreamRecord{}, err
	}
	return s.Get(ctx, rec.Name)
}

// ResolveDigest fills the digest for the desired version without creating a
// second user-visible version. Its revision bump still wakes other replicas.
func (s *Store) ResolveDigest(ctx context.Context, record broker.UpstreamRecord, digest string) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, s.db.Rebind(`
		UPDATE airlock_upstreams SET image_digest = $1
		WHERE name = $2 AND version = $3 AND upstream_json = $4 AND image_digest = ''`),
		digest, record.Name, record.Version, string(record.Upstream))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return broker.ErrUpstreamConflict
	}
	if _, err := tx.ExecContext(ctx, s.db.Rebind(`
		UPDATE airlock_upstream_history SET image_digest = $1 WHERE name = $2 AND version = $3`),
		digest, record.Name, record.Version); err != nil {
		return err
	}
	if err := bumpRevisionTx(ctx, tx, s.db); err != nil {
		return err
	}
	return tx.Commit()
}

// UpgradeDigest replaces the pinned image digest, records history, and bumps revision.
func (s *Store) UpgradeDigest(ctx context.Context, name, newDigest, actor string) (broker.UpstreamRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var version int64
	var upstreamJSON, rulesJSON string
	query := `SELECT version, upstream_json, rules_json FROM airlock_upstreams WHERE name = $1`
	if s.db.Postgres() {
		query += ` FOR UPDATE`
	}
	err = tx.QueryRowContext(ctx, s.db.Rebind(query), name).Scan(&version, &upstreamJSON, &rulesJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return broker.UpstreamRecord{}, broker.ErrUpstreamNotFound
	}
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	nextVersion := version + 1
	nowUnix := s.now().Unix()
	res, err := tx.ExecContext(ctx, s.db.Rebind(`
		UPDATE airlock_upstreams
		SET version = $1, image_digest = $2, updated_by = $3, updated_unix = $4
		WHERE name = $5 AND version = $6`), nextVersion, newDigest, actor, nowUnix, name, version)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	if affected, err := res.RowsAffected(); err != nil {
		return broker.UpstreamRecord{}, err
	} else if affected == 0 {
		return broker.UpstreamRecord{}, broker.ErrUpstreamConflict
	}
	if err := s.insertHistoryTx(ctx, tx, name, nextVersion, newDigest, jsontext.Value(upstreamJSON), jsontext.Value(rulesJSON), actor, nowUnix); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if err := bumpRevisionTx(ctx, tx, s.db); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return broker.UpstreamRecord{}, err
	}
	return s.Get(ctx, name)
}

// ListHistory returns recent configuration versions for name (newest first).
func (s *Store) ListHistory(ctx context.Context, name string) ([]broker.UpstreamHistoryEntry, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, s.db.Rebind(`
		SELECT version, image_digest, upstream_json, rules_json, updated_by, updated_unix
		FROM airlock_upstream_history
		WHERE name = $1
		ORDER BY version DESC
		LIMIT $2`), name, maxHistoryKeep)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []broker.UpstreamHistoryEntry{}
	for rows.Next() {
		var e broker.UpstreamHistoryEntry
		var up, rules string
		var ts int64
		if err := rows.Scan(&e.Version, &e.ImageDigest, &up, &rules, &e.UpdatedBy, &ts); err != nil {
			return nil, err
		}
		e.Upstream = jsontext.Value(up)
		e.Rules = jsontext.Value(rules)
		e.UpdatedAt = time.Unix(ts, 0).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// Rollback restores upstream_json, rules_json, and image_digest from targetVersion
// into a new version without touching encrypted secrets.
func (s *Store) Rollback(ctx context.Context, name string, targetVersion int64, actor string) (broker.UpstreamRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var curVersion int64
	curQuery := `SELECT version FROM airlock_upstreams WHERE name = $1`
	if s.db.Postgres() {
		curQuery += ` FOR UPDATE`
	}
	err = tx.QueryRowContext(ctx, s.db.Rebind(curQuery), name).Scan(&curVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return broker.UpstreamRecord{}, broker.ErrUpstreamNotFound
	}
	if err != nil {
		return broker.UpstreamRecord{}, err
	}

	var digest, upstreamJSON, rulesJSON string
	err = tx.QueryRowContext(ctx, s.db.Rebind(`
		SELECT image_digest, upstream_json, rules_json
		FROM airlock_upstream_history
		WHERE name = $1 AND version = $2`), name, targetVersion).Scan(&digest, &upstreamJSON, &rulesJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return broker.UpstreamRecord{}, broker.ErrUpstreamHistoryNotFound
	}
	if err != nil {
		return broker.UpstreamRecord{}, err
	}

	nextVersion := curVersion + 1
	nowUnix := s.now().Unix()
	res, err := tx.ExecContext(ctx, s.db.Rebind(`
		UPDATE airlock_upstreams
		SET version = $1, image_digest = $2, upstream_json = $3, rules_json = $4, updated_by = $5, updated_unix = $6
		WHERE name = $7 AND version = $8`), nextVersion, digest, upstreamJSON, rulesJSON, actor, nowUnix, name, curVersion)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	if affected, err := res.RowsAffected(); err != nil {
		return broker.UpstreamRecord{}, err
	} else if affected == 0 {
		return broker.UpstreamRecord{}, broker.ErrUpstreamConflict
	}
	if err := s.insertHistoryTx(ctx, tx, name, nextVersion, digest, jsontext.Value(upstreamJSON), jsontext.Value(rulesJSON), actor, nowUnix); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if err := bumpRevisionTx(ctx, tx, s.db); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return broker.UpstreamRecord{}, err
	}
	return s.Get(ctx, name)
}

// Delete removes the upstream, its encrypted secrets, and history, and bumps revision.
func (s *Store) Delete(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, s.db.Rebind(`DELETE FROM airlock_upstreams WHERE name = $1`), name)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return broker.ErrUpstreamNotFound
	}
	if _, err := tx.ExecContext(ctx, s.db.Rebind(`DELETE FROM airlock_upstream_secrets WHERE name = $1`), name); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.db.Rebind(`DELETE FROM airlock_upstream_history WHERE name = $1`), name); err != nil {
		return err
	}
	if err := bumpRevisionTx(ctx, tx, s.db); err != nil {
		return err
	}
	return tx.Commit()
}

// ResolveSecretMap decrypts and returns all KV secrets stored for name.
func (s *Store) ResolveSecretMap(ctx context.Context, name string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var ciphertext string
	err := s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT ciphertext FROM airlock_upstream_secrets WHERE name = $1`), name).Scan(&ciphertext)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if s.sealer == nil {
		return nil, broker.ErrUpstreamEncryptionRequired
	}
	plain, err := s.sealer.Open(secretAADPref+name, ciphertext)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	var kv map[string]string
	if err := json.Unmarshal(plain, &kv); err != nil {
		return nil, err
	}
	return kv, nil
}

// ResolveSecretKey decrypts one secret key for name (defaulting empty key to "token").
func (s *Store) ResolveSecretKey(ctx context.Context, name, key string) (string, error) {
	if key == "" {
		key = "token"
	}
	kv, err := s.ResolveSecretMap(ctx, name)
	if err != nil {
		return "", err
	}
	if len(kv) == 0 {
		return "", fmt.Errorf("no stored secret for upstream %q", name)
	}
	val, ok := kv[key]
	if !ok || val == "" {
		// Fallback: if single key stored and caller didn't specify a custom key
		if key == "token" && len(kv) == 1 {
			for _, v := range kv {
				return v, nil
			}
		}
		return "", fmt.Errorf("secret key %q not found for upstream %q", key, name)
	}
	return val, nil
}

func (s *Store) applySecretActionTx(
	ctx context.Context,
	tx *sql.Tx,
	name string,
	action broker.UpstreamSecretAction,
	updates map[string]string,
	deletes []string,
	actor string,
	nowUnix int64,
) error {
	switch action {
	case "", broker.SecretKeep:
		if len(updates) == 0 && len(deletes) == 0 {
			return nil
		}
	case broker.SecretClear:
		_, err := tx.ExecContext(ctx, s.db.Rebind(`DELETE FROM airlock_upstream_secrets WHERE name = $1`), name)
		return err
	case broker.SecretSet:
		if len(updates) == 0 {
			_, err := tx.ExecContext(ctx, s.db.Rebind(`DELETE FROM airlock_upstream_secrets WHERE name = $1`), name)
			return err
		}
		var prevVer int64
		err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT version FROM airlock_upstream_secrets WHERE name = $1`), name).Scan(&prevVer)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return s.writeSecretTx(ctx, tx, name, updates, prevVer+1, actor, nowUnix)
	default:
		return fmt.Errorf("%w: unknown secretAction %q", broker.ErrUpstreamInvalid, action)
	}

	// Partial KV update (SecretKeep + updates/deletes)
	if s.sealer == nil {
		return broker.ErrUpstreamEncryptionRequired
	}
	var ciphertext string
	var prevVer int64
	err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT ciphertext, version FROM airlock_upstream_secrets WHERE name = $1`), name).Scan(&ciphertext, &prevVer)
	kv := map[string]string{}
	if err == nil {
		plain, err := s.sealer.Open(secretAADPref+name, ciphertext)
		if err != nil {
			return err
		}
		defer clear(plain)
		if err := json.Unmarshal(plain, &kv); err != nil {
			return err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	maps.Copy(kv, updates)
	for _, k := range deletes {
		delete(kv, k)
	}
	if len(kv) == 0 {
		_, err := tx.ExecContext(ctx, s.db.Rebind(`DELETE FROM airlock_upstream_secrets WHERE name = $1`), name)
		return err
	}
	return s.writeSecretTx(ctx, tx, name, kv, prevVer+1, actor, nowUnix)
}

func (s *Store) writeSecretTx(
	ctx context.Context,
	tx *sql.Tx,
	name string,
	kv map[string]string,
	version int64,
	actor string,
	nowUnix int64,
) error {
	if s.sealer == nil {
		return broker.ErrUpstreamEncryptionRequired
	}
	plain, err := json.Marshal(kv)
	if err != nil {
		return err
	}
	defer clear(plain)
	ciphertext, err := s.sealer.Seal(secretAADPref+name, plain)
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	keysJSON, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, s.db.Rebind(`
		INSERT INTO airlock_upstream_secrets (name, ciphertext, secret_keys, version, updated_by, updated_unix)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT(name) DO UPDATE SET
			ciphertext = excluded.ciphertext,
			secret_keys = excluded.secret_keys,
			version = excluded.version,
			updated_by = excluded.updated_by,
			updated_unix = excluded.updated_unix`),
		name, ciphertext, string(keysJSON), version, actor, nowUnix)
	return err
}

func (s *Store) insertHistoryTx(
	ctx context.Context,
	tx *sql.Tx,
	name string,
	version int64,
	digest string,
	upstreamJSON, rulesJSON jsontext.Value,
	actor string,
	nowUnix int64,
) error {
	if _, err := tx.ExecContext(ctx, s.db.Rebind(`
		INSERT INTO airlock_upstream_history (name, version, image_digest, upstream_json, rules_json, updated_by, updated_unix)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`),
		name, version, digest, string(upstreamJSON), string(rulesJSON), actor, nowUnix); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, s.db.Rebind(`
		DELETE FROM airlock_upstream_history
		WHERE name = $1 AND version NOT IN (
			SELECT version FROM airlock_upstream_history WHERE name = $1 ORDER BY version DESC LIMIT $2
		)`), name, maxHistoryKeep)
	return err
}

func bumpRevisionTx(ctx context.Context, tx *sql.Tx, db *sqldb.DB) error {
	return schema.BumpRevisionTx(ctx, tx, db, "upstreams")
}

type scanner interface{ Scan(...any) error }

func scanRecord(row scanner) (broker.UpstreamRecord, error) {
	var rec broker.UpstreamRecord
	var enabled int64
	var upstreamJSON, rulesJSON, keysJSON string
	var createdUnix, updatedUnix, secretUpdatedUnix int64
	if err := row.Scan(
		&rec.Name, &enabled, &rec.Version, &rec.ImageDigest, &upstreamJSON, &rulesJSON,
		&rec.CreatedBy, &rec.UpdatedBy, &createdUnix, &updatedUnix,
		&keysJSON, &rec.SecretVersion, &secretUpdatedUnix,
	); err != nil {
		return broker.UpstreamRecord{}, err
	}
	rec.Enabled = enabled != 0
	rec.Upstream = jsontext.Value(upstreamJSON)
	rec.Rules = jsontext.Value(rulesJSON)
	rec.CreatedAt = time.Unix(createdUnix, 0).UTC()
	rec.UpdatedAt = time.Unix(updatedUnix, 0).UTC()
	rec.HasSecret = rec.SecretVersion > 0
	if rec.HasSecret {
		_ = json.Unmarshal([]byte(keysJSON), &rec.SecretKeys)
		rec.SecretUpdatedAt = time.Unix(secretUpdatedUnix, 0).UTC()
	}
	return rec, nil
}
