// Package exportstore persists dynamic tool, rule, resource and prompt
// exposure configurations with optional AEAD sealing at rest.
package exportstore

import (
	"context"
	"database/sql"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/storage/schema"
	"github.com/kochabx/airlock/internal/storage/seal"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

const queryTimeout = 5 * time.Second

// Store manages airlock_exports and airlock_meta.
type Store struct {
	db     *sqldb.DB
	sealer broker.Sealer
	Clock  func() time.Time
}

var _ controlplane.ExportsStore = (*Store)(nil)

// Open migrates the database and returns an exportstore Store.
func Open(ctx context.Context, db *sqldb.DB, sealer broker.Sealer) (*Store, error) {
	if err := schema.Migrate(ctx, db); err != nil {
		return nil, fmt.Errorf("exportstore schema: %w", err)
	}
	if v, ok := sealer.(*seal.Sealer); ok && v == nil {
		sealer = nil
	}
	return &Store{db: db, sealer: sealer}, nil
}

func (s *Store) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}

func exportAAD(kind controlplane.ExportKind, id string) string {
	return "export:" + string(kind) + ":" + id
}

func (s *Store) sealSpec(kind controlplane.ExportKind, id string, spec jsontext.Value) (string, error) {
	raw := string(spec)
	if raw == "" {
		raw = "{}"
	}
	if s.sealer == nil {
		return raw, nil
	}
	return s.sealer.Seal(exportAAD(kind, id), []byte(raw))
}

func (s *Store) openSpec(kind controlplane.ExportKind, id, stored string) (jsontext.Value, error) {
	if seal.IsSealed(stored) {
		if s.sealer == nil {
			return nil, fmt.Errorf("%w: sealed export cannot be opened without secretKey", controlplane.ErrExportInvalid)
		}
		plain, err := s.sealer.Open(exportAAD(kind, id), stored)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", controlplane.ErrExportInvalid, err)
		}
		return jsontext.Value(plain), nil
	}
	if stored == "" {
		return jsontext.Value("{}"), nil
	}
	return jsontext.Value(stored), nil
}

func (s *Store) List(ctx context.Context, kind controlplane.ExportKind) ([]controlplane.ExportRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var (
		rows *sql.Rows
		err  error
	)
	if kind != "" {
		rows, err = s.db.QueryContext(ctx, s.db.Rebind(`
			SELECT kind, id, priority, enabled, spec_sealed, version, created_by, updated_by, created_unix, updated_unix
			FROM airlock_exports WHERE kind = $1 ORDER BY priority ASC, id ASC`), string(kind))
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT kind, id, priority, enabled, spec_sealed, version, created_by, updated_by, created_unix, updated_unix
			FROM airlock_exports ORDER BY kind ASC, priority ASC, id ASC`)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []controlplane.ExportRecord{}
	for rows.Next() {
		rec, err := s.scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) Get(ctx context.Context, kind controlplane.ExportKind, id string) (controlplane.ExportRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	row := s.db.QueryRowContext(ctx, s.db.Rebind(`
		SELECT kind, id, priority, enabled, spec_sealed, version, created_by, updated_by, created_unix, updated_unix
		FROM airlock_exports WHERE kind = $1 AND id = $2`), string(kind), id)
	rec, err := s.scanRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return controlplane.ExportRecord{}, controlplane.ErrExportNotFound
	}
	return rec, err
}

func (s *Store) Put(ctx context.Context, rec controlplane.ExportRecord, actor string, expectedVersion int64) (controlplane.ExportRecord, error) {
	if !controlplane.ValidExportKind(rec.Kind) || rec.ID == "" {
		return controlplane.ExportRecord{}, controlplane.ErrExportInvalid
	}
	sealed, err := s.sealSpec(rec.Kind, rec.ID, rec.Spec)
	if err != nil {
		return controlplane.ExportRecord{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		nowUnix := sqldb.UnixNano(s.now())
		enabled := int64(0)
		if rec.Enabled {
			enabled = 1
		}
		if expectedVersion == 0 {
			var exists int
			if err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT COUNT(*) FROM airlock_exports WHERE kind = $1 AND id = $2`),
				string(rec.Kind), rec.ID).Scan(&exists); err != nil {
				return err
			}
			if exists > 0 {
				return controlplane.ErrExportConflict
			}
			if _, err := tx.ExecContext(ctx, s.db.Rebind(`
				INSERT INTO airlock_exports
				(kind, id, priority, enabled, spec_sealed, version, created_by, updated_by, created_unix, updated_unix)
				VALUES ($1, $2, $3, $4, $5, 1, $6, $6, $7, $7)`),
				string(rec.Kind), rec.ID, rec.Priority, enabled, sealed, actor, nowUnix); err != nil {
				return err
			}
		} else {
			var curVer int64
			err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT version FROM airlock_exports WHERE kind = $1 AND id = $2`),
				string(rec.Kind), rec.ID).Scan(&curVer)
			if errors.Is(err, sql.ErrNoRows) {
				return controlplane.ErrExportNotFound
			}
			if err != nil {
				return err
			}
			if curVer != expectedVersion {
				return controlplane.ErrExportConflict
			}
			if err := s.db.ExecCAS(ctx, tx, `
				UPDATE airlock_exports
				SET priority = $1, enabled = $2, spec_sealed = $3, version = $4, updated_by = $5, updated_unix = $6
				WHERE kind = $7 AND id = $8 AND version = $9`,
				controlplane.ErrExportConflict,
				rec.Priority, enabled, sealed, expectedVersion+1, actor, nowUnix, string(rec.Kind), rec.ID, expectedVersion); err != nil {
				return err
			}
		}
		return bumpRevisionTx(ctx, tx, s.db)
	})
	if err != nil {
		return controlplane.ExportRecord{}, err
	}
	return s.Get(ctx, rec.Kind, rec.ID)
}

func (s *Store) Delete(ctx context.Context, kind controlplane.ExportKind, id string, expectedVersion int64) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	return s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var curVer int64
		err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT version FROM airlock_exports WHERE kind = $1 AND id = $2`),
			string(kind), id).Scan(&curVer)
		if errors.Is(err, sql.ErrNoRows) {
			return controlplane.ErrExportNotFound
		}
		if err != nil {
			return err
		}
		if expectedVersion > 0 && curVer != expectedVersion {
			return controlplane.ErrExportConflict
		}
		if err := s.db.ExecCAS(ctx, tx, `DELETE FROM airlock_exports WHERE kind = $1 AND id = $2 AND version = $3`,
			controlplane.ErrExportConflict, string(kind), id, curVer); err != nil {
			return err
		}
		return bumpRevisionTx(ctx, tx, s.db)
	})
}

func (s *Store) ReorderRules(ctx context.Context, ids []string, actor string) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	return s.db.WithTx(ctx, func(tx *sql.Tx) error {
		nowUnix := sqldb.UnixNano(s.now())
		for i, id := range ids {
			if err := s.db.ExecCAS(ctx, tx, `
				UPDATE airlock_exports
				SET priority = $1, version = version + 1, updated_by = $2, updated_unix = $3
				WHERE kind = $4 AND id = $5`,
				controlplane.ErrExportNotFound,
				int64(i+1), actor, nowUnix, string(controlplane.ExportKindRule), id); err != nil {
				return err
			}
		}
		return bumpRevisionTx(ctx, tx, s.db)
	})
}

func (s *Store) Revision(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var rev int64
	err := s.db.QueryRowContext(ctx, `SELECT revision FROM airlock_revisions WHERE name = 'exports'`).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		return "0", nil
	}
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(rev, 10), nil
}

func (s *Store) GetMeta(ctx context.Context, key string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var val string
	err := s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT value FROM airlock_meta WHERE key = $1`), key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

func (s *Store) SetMetaOnce(ctx context.Context, key, value string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	res, err := s.db.ExecContext(ctx, s.db.Rebind(`
		INSERT INTO airlock_meta (key, value, updated_unix)
		VALUES ($1, $2, $3) ON CONFLICT (key) DO NOTHING`),
		key, value, sqldb.UnixNano(s.now()))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func bumpRevisionTx(ctx context.Context, tx *sql.Tx, db *sqldb.DB) error {
	_, err := tx.ExecContext(ctx, db.Rebind(`
		INSERT INTO airlock_revisions (name, revision) VALUES ('exports', 1)
		ON CONFLICT (name) DO UPDATE SET revision = airlock_revisions.revision + 1`))
	return err
}

func (s *Store) scanRecord(sc interface{ Scan(dest ...any) error }) (controlplane.ExportRecord, error) {
	var (
		rec         controlplane.ExportRecord
		kindStr     string
		enabled     int64
		stored      string
		createdUnix int64
		updatedUnix int64
	)
	if err := sc.Scan(
		&kindStr, &rec.ID, &rec.Priority, &enabled, &stored, &rec.Version,
		&rec.CreatedBy, &rec.UpdatedBy, &createdUnix, &updatedUnix,
	); err != nil {
		return controlplane.ExportRecord{}, err
	}
	rec.Kind = controlplane.ExportKind(kindStr)
	rec.Enabled = enabled != 0
	spec, err := s.openSpec(rec.Kind, rec.ID, stored)
	if err != nil {
		return controlplane.ExportRecord{}, err
	}
	rec.Spec = spec
	rec.CreatedAt = sqldb.FromUnixNano(createdUnix)
	rec.UpdatedAt = sqldb.FromUnixNano(updatedUnix)
	return rec, nil
}
