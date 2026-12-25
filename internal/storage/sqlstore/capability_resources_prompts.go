package sqlstore

import (
	"context"
	"database/sql"
	"errors"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func (s *CapabilityStore) ListResources(ctx context.Context) ([]controlplane.ResourceRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `SELECT name, upstream, enabled, spec_sealed, version, updated_by, updated_unix FROM airlock_resources ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []controlplane.ResourceRecord{}
	for rows.Next() {
		r, err := s.scanResource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *CapabilityStore) GetResource(ctx context.Context, name string) (controlplane.ResourceRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	row := s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT name, upstream, enabled, spec_sealed, version, updated_by, updated_unix FROM airlock_resources WHERE name = $1`), name)
	r, err := s.scanResource(row)
	if errors.Is(err, sql.ErrNoRows) {
		return controlplane.ResourceRecord{}, controlplane.ErrToolNotFound
	}
	return r, err
}

func (s *CapabilityStore) scanResource(sc sqldb.RowScanner) (controlplane.ResourceRecord, error) {
	var r controlplane.ResourceRecord
	var enabled int64
	var specSealed string
	var updatedUnix int64
	if err := sc.Scan(&r.Name, &r.Upstream, &enabled, &specSealed, &r.Version, &r.UpdatedBy, &updatedUnix); err != nil {
		return controlplane.ResourceRecord{}, err
	}
	r.Enabled = enabled != 0
	if err := s.openJSON("resource", r.Name, specSealed, &r.Spec); err != nil {
		return controlplane.ResourceRecord{}, err
	}
	r.UpdatedAt = sqldb.FromUnixNano(updatedUnix)
	return r, nil
}

func (s *CapabilityStore) PutResource(ctx context.Context, r controlplane.ResourceRecord, actor string, expectedVersion int64) (controlplane.ResourceRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if r.Name == "" || r.Upstream == "" {
		return controlplane.ResourceRecord{}, controlplane.ErrToolInvalid
	}
	r.Spec.Name = r.Name
	r.Spec.Upstream = r.Upstream
	sealed, err := s.sealJSON("resource", r.Name, r.Spec)
	if err != nil {
		return controlplane.ResourceRecord{}, err
	}
	enabled := int64(0)
	if r.Enabled {
		enabled = 1
	}
	nowUnix := sqldb.UnixNano(s.now())
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var curVersion int64
		err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT version FROM airlock_resources WHERE name = $1`), r.Name).Scan(&curVersion)
		if errors.Is(err, sql.ErrNoRows) {
			if expectedVersion != 0 {
				return controlplane.ErrToolConflict
			}
			if _, err := tx.ExecContext(ctx, s.db.Rebind(`
				INSERT INTO airlock_resources (name, upstream, enabled, spec_sealed, version, updated_by, updated_unix)
				VALUES ($1, $2, $3, $4, 1, $5, $6)`),
				r.Name, r.Upstream, enabled, sealed, actor, nowUnix); err != nil {
				return err
			}
			return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCapabilities)
		}
		if err != nil {
			return err
		}
		if expectedVersion != 0 && curVersion != expectedVersion {
			return controlplane.ErrToolConflict
		}
		if err := s.db.ExecCAS(ctx, tx, `
			UPDATE airlock_resources
			SET upstream = $1, enabled = $2, spec_sealed = $3, version = $4, updated_by = $5, updated_unix = $6
			WHERE name = $7 AND version = $8`,
			controlplane.ErrToolConflict,
			r.Upstream, enabled, sealed, curVersion+1, actor, nowUnix, r.Name, curVersion); err != nil {
			return err
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCapabilities)
	})
	if err != nil {
		return controlplane.ResourceRecord{}, err
	}
	s.changed()
	return s.GetResource(ctx, r.Name)
}

func (s *CapabilityStore) DeleteResource(ctx context.Context, name string, expectedVersion int64) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var curVersion int64
		err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT version FROM airlock_resources WHERE name = $1`), name).Scan(&curVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return controlplane.ErrToolNotFound
		}
		if err != nil {
			return err
		}
		if expectedVersion != 0 && curVersion != expectedVersion {
			return controlplane.ErrToolConflict
		}
		if err := s.db.ExecCAS(ctx, tx, `DELETE FROM airlock_resources WHERE name = $1 AND version = $2`,
			controlplane.ErrToolConflict, name, curVersion); err != nil {
			return err
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCapabilities)
	})
	if err != nil {
		return err
	}
	s.changed()
	return nil
}

func (s *CapabilityStore) ListPrompts(ctx context.Context) ([]controlplane.PromptRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `SELECT name, upstream, enabled, spec_sealed, version, updated_by, updated_unix FROM airlock_prompts ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []controlplane.PromptRecord{}
	for rows.Next() {
		p, err := s.scanPrompt(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *CapabilityStore) GetPrompt(ctx context.Context, name string) (controlplane.PromptRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	row := s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT name, upstream, enabled, spec_sealed, version, updated_by, updated_unix FROM airlock_prompts WHERE name = $1`), name)
	p, err := s.scanPrompt(row)
	if errors.Is(err, sql.ErrNoRows) {
		return controlplane.PromptRecord{}, controlplane.ErrToolNotFound
	}
	return p, err
}

func (s *CapabilityStore) scanPrompt(sc sqldb.RowScanner) (controlplane.PromptRecord, error) {
	var p controlplane.PromptRecord
	var enabled int64
	var specSealed string
	var updatedUnix int64
	if err := sc.Scan(&p.Name, &p.Upstream, &enabled, &specSealed, &p.Version, &p.UpdatedBy, &updatedUnix); err != nil {
		return controlplane.PromptRecord{}, err
	}
	p.Enabled = enabled != 0
	if err := s.openJSON("prompt", p.Name, specSealed, &p.Spec); err != nil {
		return controlplane.PromptRecord{}, err
	}
	p.UpdatedAt = sqldb.FromUnixNano(updatedUnix)
	return p, nil
}

func (s *CapabilityStore) PutPrompt(ctx context.Context, p controlplane.PromptRecord, actor string, expectedVersion int64) (controlplane.PromptRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if p.Name == "" || p.Upstream == "" {
		return controlplane.PromptRecord{}, controlplane.ErrToolInvalid
	}
	p.Spec.Name = p.Name
	p.Spec.Upstream = p.Upstream
	sealed, err := s.sealJSON("prompt", p.Name, p.Spec)
	if err != nil {
		return controlplane.PromptRecord{}, err
	}
	enabled := int64(0)
	if p.Enabled {
		enabled = 1
	}
	nowUnix := sqldb.UnixNano(s.now())
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var curVersion int64
		err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT version FROM airlock_prompts WHERE name = $1`), p.Name).Scan(&curVersion)
		if errors.Is(err, sql.ErrNoRows) {
			if expectedVersion != 0 {
				return controlplane.ErrToolConflict
			}
			if _, err := tx.ExecContext(ctx, s.db.Rebind(`
				INSERT INTO airlock_prompts (name, upstream, enabled, spec_sealed, version, updated_by, updated_unix)
				VALUES ($1, $2, $3, $4, 1, $5, $6)`),
				p.Name, p.Upstream, enabled, sealed, actor, nowUnix); err != nil {
				return err
			}
			return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCapabilities)
		}
		if err != nil {
			return err
		}
		if expectedVersion != 0 && curVersion != expectedVersion {
			return controlplane.ErrToolConflict
		}
		if err := s.db.ExecCAS(ctx, tx, `
			UPDATE airlock_prompts
			SET upstream = $1, enabled = $2, spec_sealed = $3, version = $4, updated_by = $5, updated_unix = $6
			WHERE name = $7 AND version = $8`,
			controlplane.ErrToolConflict,
			p.Upstream, enabled, sealed, curVersion+1, actor, nowUnix, p.Name, curVersion); err != nil {
			return err
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCapabilities)
	})
	if err != nil {
		return controlplane.PromptRecord{}, err
	}
	s.changed()
	return s.GetPrompt(ctx, p.Name)
}

func (s *CapabilityStore) DeletePrompt(ctx context.Context, name string, expectedVersion int64) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var curVersion int64
		err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT version FROM airlock_prompts WHERE name = $1`), name).Scan(&curVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return controlplane.ErrToolNotFound
		}
		if err != nil {
			return err
		}
		if expectedVersion != 0 && curVersion != expectedVersion {
			return controlplane.ErrToolConflict
		}
		if err := s.db.ExecCAS(ctx, tx, `DELETE FROM airlock_prompts WHERE name = $1 AND version = $2`,
			controlplane.ErrToolConflict, name, curVersion); err != nil {
			return err
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCapabilities)
	})
	if err != nil {
		return err
	}
	s.changed()
	return nil
}
