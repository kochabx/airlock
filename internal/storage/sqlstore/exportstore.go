package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

// ExportStore manages airlock_exports and airlock_meta.
type ExportStore struct {
	db     *sqldb.DB
	sealer broker.Sealer
	Clock  func() time.Time
}

var _ controlplane.ExportsStore = (*ExportStore)(nil)

// OpenExports migrates the database and returns an exportstore ExportStore.
func OpenExports(ctx context.Context, db *sqldb.DB, sealer broker.Sealer) (*ExportStore, error) {
	if err := Migrate(ctx, db); err != nil {
		return nil, fmt.Errorf("exportstore schema: %w", err)
	}
	return &ExportStore{db: db, sealer: normalizeSealer(sealer)}, nil
}

func (s *ExportStore) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}

func exportAAD(kind controlplane.ExportKind, id string) string {
	return "export:" + string(kind) + ":" + id
}

func (s *ExportStore) sealSpec(kind controlplane.ExportKind, id string, spec jsontext.Value) (string, error) {
	raw := string(spec)
	if raw == "" {
		raw = "{}"
	}
	if s.sealer == nil {
		return raw, nil
	}
	return s.sealer.Seal(exportAAD(kind, id), []byte(raw))
}

func (s *ExportStore) openSpec(kind controlplane.ExportKind, id, stored string) (jsontext.Value, error) {
	if IsSealed(stored) {
		if s.sealer == nil {
			return nil, fmt.Errorf("%w: sealed export cannot be opened without secretKey", controlplane.ErrExportInvalid)
		}
		plain, err := s.sealer.Open(exportAAD(kind, id), stored)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", controlplane.ErrExportInvalid, err)
		}
		return jsontext.Value(plain), nil
	}
	if stored == "" {
		return jsontext.Value("{}"), nil
	}
	return jsontext.Value(stored), nil
}

func (s *ExportStore) List(ctx context.Context, kind controlplane.ExportKind) ([]controlplane.ExportRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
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

func (s *ExportStore) Get(ctx context.Context, kind controlplane.ExportKind, id string) (controlplane.ExportRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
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

func (s *ExportStore) Put(ctx context.Context, rec controlplane.ExportRecord, actor string,
	expectedVersion int64) (controlplane.ExportRecord, error) {
	if !controlplane.ValidExportKind(rec.Kind) || rec.ID == "" {
		return controlplane.ExportRecord{}, controlplane.ErrExportInvalid
	}
	sealed, err := s.sealSpec(rec.Kind, rec.ID, rec.Spec)
	if err != nil {
		return controlplane.ExportRecord{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		if err := s.putExportTx(ctx, tx, rec, sealed, actor, sqldb.UnixNano(s.now()), expectedVersion); err != nil {
			return err
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainExports)
	})
	if err != nil {
		return controlplane.ExportRecord{}, err
	}
	return s.Get(ctx, rec.Kind, rec.ID)
}

func (s *ExportStore) BatchPut(ctx context.Context, items []controlplane.ExportBatchPutItem,
	actor string) ([]controlplane.ExportRecord, error) {
	if len(items) == 0 {
		return nil, nil
	}
	sealed := make([]string, len(items))
	for i, item := range items {
		if !controlplane.ValidExportKind(item.Record.Kind) || item.Record.ID == "" {
			return nil, controlplane.ErrExportInvalid
		}
		var err error
		sealed[i], err = s.sealSpec(item.Record.Kind, item.Record.ID, item.Record.Spec)
		if err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		nowUnix := sqldb.UnixNano(s.now())
		for i, item := range items {
			if err := s.putExportTx(ctx, tx, item.Record, sealed[i], actor, nowUnix, item.ExpectedVersion); err != nil {
				return err
			}
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainExports)
	})
	if err != nil {
		return nil, err
	}
	out := make([]controlplane.ExportRecord, 0, len(items))
	for _, item := range items {
		rec, err := s.Get(ctx, item.Record.Kind, item.Record.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}

func (s *ExportStore) ReplaceAll(ctx context.Context, records []controlplane.ExportRecord, actor string) error {
	sealed := make([]string, len(records))
	for i, rec := range records {
		if !controlplane.ValidExportKind(rec.Kind) || rec.ID == "" {
			return controlplane.ErrExportInvalid
		}
		var err error
		sealed[i], err = s.sealSpec(rec.Kind, rec.ID, rec.Spec)
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	return s.db.WithTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM airlock_exports`); err != nil {
			return err
		}
		nowUnix := sqldb.UnixNano(s.now())
		for i, rec := range records {
			if err := s.putExportTx(ctx, tx, rec, sealed[i], actor, nowUnix, 0); err != nil {
				return err
			}
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainExports)
	})
}

func (s *ExportStore) putExportTx(ctx context.Context, tx *sql.Tx, rec controlplane.ExportRecord,
	sealed, actor string, nowUnix, expectedVersion int64) error {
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
		_, err := tx.ExecContext(ctx, s.db.Rebind(`
			INSERT INTO airlock_exports
			(kind, id, priority, enabled, spec_sealed, version, created_by, updated_by, created_unix, updated_unix)
			VALUES ($1, $2, $3, $4, $5, 1, $6, $6, $7, $7)`),
			string(rec.Kind), rec.ID, rec.Priority, enabled, sealed, actor, nowUnix)
		return err
	}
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
	return s.db.ExecCAS(ctx, tx, `
		UPDATE airlock_exports
		SET priority = $1, enabled = $2, spec_sealed = $3, version = $4, updated_by = $5, updated_unix = $6
		WHERE kind = $7 AND id = $8 AND version = $9`,
		controlplane.ErrExportConflict,
		rec.Priority, enabled, sealed, expectedVersion+1, actor, nowUnix, string(rec.Kind), rec.ID, expectedVersion)
}

func (s *ExportStore) Delete(ctx context.Context, kind controlplane.ExportKind, id string, expectedVersion int64) error {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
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
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainExports)
	})
}

func (s *ExportStore) ReorderRules(ctx context.Context, ids []string, actor string) error {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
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
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainExports)
	})
}

func (s *ExportStore) Revision(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	return ReadRevision(ctx, s.db, controlplane.DomainExports)
}

func (s *ExportStore) GetMeta(ctx context.Context, key string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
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

func (s *ExportStore) SetMetaOnce(ctx context.Context, key, value string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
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

func (s *ExportStore) scanRecord(sc interface{ Scan(dest ...any) error }) (controlplane.ExportRecord, error) {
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
