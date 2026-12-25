package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func (s *CapabilityStore) ListVariants(ctx context.Context, upstream, downstream string) ([]controlplane.ToolVariant, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var clauses []string
	var args []any
	if upstream != "" {
		clauses = append(clauses, fmt.Sprintf("upstream = $%d", len(args)+1))
		args = append(args, upstream)
	}
	if downstream != "" {
		clauses = append(clauses, fmt.Sprintf("downstream = $%d", len(args)+1))
		args = append(args, downstream)
	}
	query := `SELECT name, upstream, downstream, enabled, spec_sealed, version, updated_by, updated_unix FROM airlock_tool_variants`
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY name ASC"
	rows, err := s.db.QueryContext(ctx, s.db.Rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []controlplane.ToolVariant{}
	for rows.Next() {
		v, err := s.scanVariant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *CapabilityStore) scanVariant(sc sqldb.RowScanner) (controlplane.ToolVariant, error) {
	var v controlplane.ToolVariant
	var enabled int64
	var specSealed string
	var updatedUnix int64
	if err := sc.Scan(&v.Name, &v.Upstream, &v.Downstream, &enabled, &specSealed, &v.Version, &v.UpdatedBy, &updatedUnix); err != nil {
		return controlplane.ToolVariant{}, err
	}
	v.Enabled = enabled != 0
	if err := s.openJSON("variant", v.Name, specSealed, &v.Spec); err != nil {
		return controlplane.ToolVariant{}, err
	}
	if v.Spec.ExposedName == "" {
		v.Spec.ExposedName = v.Name
	}
	v.UpdatedAt = sqldb.FromUnixNano(updatedUnix)
	return v, nil
}

func (s *CapabilityStore) PutVariant(ctx context.Context, v controlplane.ToolVariant, actor string, expectedVersion int64) (controlplane.ToolVariant, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if v.Name == "" || v.Upstream == "" || v.Downstream == "" {
		return controlplane.ToolVariant{}, controlplane.ErrToolInvalid
	}
	if v.Spec.ExposedName == "" {
		v.Spec.ExposedName = v.Name
	}
	sealed, err := s.sealJSON("variant", v.Name, v.Spec)
	if err != nil {
		return controlplane.ToolVariant{}, err
	}
	enabled := int64(0)
	if v.Enabled {
		enabled = 1
	}
	nowUnix := sqldb.UnixNano(s.now())
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var toolExists int
		if err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT COUNT(*) FROM airlock_tools WHERE upstream = $1 AND downstream = $2`), v.Upstream, v.Downstream).Scan(&toolExists); err != nil {
			return err
		}
		if toolExists == 0 {
			return controlplane.ErrToolNotFound
		}
		var curVersion int64
		err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT version FROM airlock_tool_variants WHERE name = $1`), v.Name).Scan(&curVersion)
		if errors.Is(err, sql.ErrNoRows) {
			if expectedVersion != 0 {
				return controlplane.ErrToolConflict
			}
			if _, err := tx.ExecContext(ctx, s.db.Rebind(`
				INSERT INTO airlock_tool_variants (name, upstream, downstream, enabled, spec_sealed, version, updated_by, updated_unix)
				VALUES ($1, $2, $3, $4, $5, 1, $6, $7)`),
				v.Name, v.Upstream, v.Downstream, enabled, sealed, actor, nowUnix); err != nil {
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
			UPDATE airlock_tool_variants
			SET upstream = $1, downstream = $2, enabled = $3, spec_sealed = $4, version = $5, updated_by = $6, updated_unix = $7
			WHERE name = $8 AND version = $9`,
			controlplane.ErrToolConflict,
			v.Upstream, v.Downstream, enabled, sealed, curVersion+1, actor, nowUnix, v.Name, curVersion); err != nil {
			return err
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCapabilities)
	})
	if err != nil {
		return controlplane.ToolVariant{}, err
	}
	s.changed()
	var out controlplane.ToolVariant
	row := s.db.QueryRowContext(ctx, s.db.Rebind(`
		SELECT name, upstream, downstream, enabled, spec_sealed, version, updated_by, updated_unix
		FROM airlock_tool_variants WHERE name = $1`), v.Name)
	out, err = s.scanVariant(row)
	return out, err
}

func (s *CapabilityStore) DeleteVariant(ctx context.Context, name string, expectedVersion int64) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var curVersion int64
		err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT version FROM airlock_tool_variants WHERE name = $1`), name).Scan(&curVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return controlplane.ErrToolNotFound
		}
		if err != nil {
			return err
		}
		if expectedVersion != 0 && curVersion != expectedVersion {
			return controlplane.ErrToolConflict
		}
		if err := s.db.ExecCAS(ctx, tx, `DELETE FROM airlock_tool_variants WHERE name = $1 AND version = $2`,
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
