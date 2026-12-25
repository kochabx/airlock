package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func (s *CapabilityStore) ListTools(ctx context.Context, upstream string, state controlplane.ToolState) ([]controlplane.ToolRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var clauses []string
	var args []any
	if upstream != "" {
		clauses = append(clauses, fmt.Sprintf("upstream = $%d", len(args)+1))
		args = append(args, upstream)
	}
	if state != "" {
		clauses = append(clauses, fmt.Sprintf("state = $%d", len(args)+1))
		args = append(args, string(state))
	}
	query := `SELECT upstream, downstream, exposed_name, state, approved_sha256, approved_descriptor,
		pending_sha256, pending_descriptor, injection_signals, approved_by, approved_unix,
		discovered_unix, spec_sealed, version, updated_by, updated_unix
		FROM airlock_tools`
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY upstream ASC, downstream ASC"
	rows, err := s.db.QueryContext(ctx, s.db.Rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []controlplane.ToolRecord{}
	for rows.Next() {
		rec, err := s.scanTool(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *CapabilityStore) GetTool(ctx context.Context, upstream, downstream string) (controlplane.ToolRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	row := s.db.QueryRowContext(ctx, s.db.Rebind(`
		SELECT upstream, downstream, exposed_name, state, approved_sha256, approved_descriptor,
			pending_sha256, pending_descriptor, injection_signals, approved_by, approved_unix,
			discovered_unix, spec_sealed, version, updated_by, updated_unix
		FROM airlock_tools
		WHERE upstream = $1 AND downstream = $2`), upstream, downstream)
	rec, err := s.scanTool(row)
	if errors.Is(err, sql.ErrNoRows) {
		return controlplane.ToolRecord{}, controlplane.ErrToolNotFound
	}
	return rec, err
}

func (s *CapabilityStore) scanTool(sc sqldb.RowScanner) (controlplane.ToolRecord, error) {
	var rec controlplane.ToolRecord
	var stateStr, approvedDesc, pendingDesc, signalsJSON, specSealed string
	var approvedUnix, discoveredUnix, updatedUnix int64
	if err := sc.Scan(
		&rec.Upstream, &rec.Downstream, &rec.ExposedName, &stateStr,
		&rec.ApprovedSHA256, &approvedDesc,
		&rec.PendingSHA256, &pendingDesc,
		&signalsJSON, &rec.ApprovedBy, &approvedUnix,
		&discoveredUnix, &specSealed, &rec.Version, &rec.UpdatedBy, &updatedUnix,
	); err != nil {
		return controlplane.ToolRecord{}, err
	}
	rec.State = controlplane.ToolState(stateStr)
	if approvedDesc != "" {
		if err := json.Unmarshal([]byte(approvedDesc), &rec.ApprovedDescriptor); err != nil {
			return controlplane.ToolRecord{}, err
		}
	}
	if pendingDesc != "" {
		if err := json.Unmarshal([]byte(pendingDesc), &rec.PendingDescriptor); err != nil {
			return controlplane.ToolRecord{}, err
		}
	}
	if signalsJSON != "" {
		_ = json.Unmarshal([]byte(signalsJSON), &rec.InjectionSignals)
	}
	if err := s.openJSON("tool", toolKey(rec.Upstream, rec.Downstream), specSealed, &rec.Spec); err != nil {
		return controlplane.ToolRecord{}, err
	}
	if rec.Spec.ExposedName == "" {
		rec.Spec.ExposedName = rec.ExposedName
	}
	rec.DiscoveredAt = sqldb.FromUnixNano(discoveredUnix)
	if approvedUnix > 0 {
		rec.ApprovedAt = sqldb.FromUnixNano(approvedUnix)
	}
	if updatedUnix > 0 {
		rec.UpdatedAt = sqldb.FromUnixNano(updatedUnix)
	}
	return rec, nil
}

func (s *CapabilityStore) UpsertToolSpec(
	ctx context.Context,
	upstream, downstream, exposedName string,
	spec controlplane.ToolSpec,
	actor string,
	expectedVersion int64,
) (controlplane.ToolRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if upstream == "" || downstream == "" {
		return controlplane.ToolRecord{}, controlplane.ErrToolInvalid
	}
	if exposedName == "" {
		exposedName = spec.ExposedName
	}
	if exposedName == "" {
		exposedName = upstream + "." + downstream
	}
	spec.ExposedName = exposedName
	sealed, err := s.sealJSON("tool", toolKey(upstream, downstream), spec)
	if err != nil {
		return controlplane.ToolRecord{}, err
	}
	nowUnix := sqldb.UnixNano(s.now())
	var stateChanged bool
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var curVersion int64
		var stateStr string
		err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT version, state FROM airlock_tools WHERE upstream = $1 AND downstream = $2`), upstream, downstream).
			Scan(&curVersion, &stateStr)
		if errors.Is(err, sql.ErrNoRows) {
			if expectedVersion != 0 {
				return controlplane.ErrToolConflict
			}
			if _, err := tx.ExecContext(ctx, s.db.Rebind(`
				INSERT INTO airlock_tools
				(upstream, downstream, exposed_name, state, discovered_unix, spec_sealed, version, updated_by, updated_unix)
				VALUES ($1, $2, $3, 'discovered', $4, $5, 1, $6, $4)`),
				upstream, downstream, exposedName, nowUnix, sealed, actor); err != nil {
				if isUniqueViolation(err) {
					return controlplane.ErrToolConflict
				}
				return err
			}
			return nil
		}
		if err != nil {
			return err
		}
		if expectedVersion != 0 && curVersion != expectedVersion {
			return controlplane.ErrToolConflict
		}
		if err := s.db.ExecCAS(ctx, tx, `
			UPDATE airlock_tools
			SET exposed_name = $1, spec_sealed = $2, version = $3, updated_by = $4, updated_unix = $5
			WHERE upstream = $6 AND downstream = $7 AND version = $8`,
			controlplane.ErrToolConflict,
			exposedName, sealed, curVersion+1, actor, nowUnix, upstream, downstream, curVersion); err != nil {
			if isUniqueViolation(err) {
				return controlplane.ErrToolConflict
			}
			return err
		}
		if controlplane.ToolState(stateStr) == controlplane.ToolActive {
			stateChanged = true
			return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCapabilities)
		}
		return nil
	})
	if err != nil {
		return controlplane.ToolRecord{}, err
	}
	if stateChanged {
		s.changed()
	}
	return s.GetTool(ctx, upstream, downstream)
}

func (s *CapabilityStore) ApproveTool(
	ctx context.Context,
	upstream, downstream, expectedSHA256 string,
	spec *controlplane.ToolSpec,
	actor string,
	expectedVersion int64,
) (controlplane.ToolRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	nowUnix := sqldb.UnixNano(s.now())
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var curVersion int64
		var exposedName, approvedSHA, approvedDesc, pendingSHA, pendingDesc, specSealed string
		err := tx.QueryRowContext(ctx, s.db.Rebind(`
			SELECT version, exposed_name, approved_sha256, approved_descriptor, pending_sha256, pending_descriptor, spec_sealed
			FROM airlock_tools WHERE upstream = $1 AND downstream = $2`), upstream, downstream).
			Scan(&curVersion, &exposedName, &approvedSHA, &approvedDesc, &pendingSHA, &pendingDesc, &specSealed)
		if errors.Is(err, sql.ErrNoRows) {
			return controlplane.ErrToolNotFound
		}
		if err != nil {
			return err
		}
		if expectedVersion != 0 && curVersion != expectedVersion {
			return controlplane.ErrToolConflict
		}

		targetSHA := pendingSHA
		targetDesc := pendingDesc
		if targetSHA == "" {
			targetSHA = approvedSHA
			targetDesc = approvedDesc
		}
		if targetSHA == "" {
			return fmt.Errorf("%w: tool %s/%s has no discovered descriptor to approve", controlplane.ErrToolInvalid, upstream, downstream)
		}
		if expectedSHA256 != "" && expectedSHA256 != targetSHA {
			return controlplane.ErrToolConflict
		}

		var finalSpec controlplane.ToolSpec
		if spec != nil {
			finalSpec = *spec
		} else if err := s.openJSON("tool", toolKey(upstream, downstream), specSealed, &finalSpec); err != nil {
			return err
		}
		if finalSpec.ExposedName != "" {
			exposedName = finalSpec.ExposedName
		} else {
			finalSpec.ExposedName = exposedName
		}
		sealed, err := s.sealJSON("tool", toolKey(upstream, downstream), finalSpec)
		if err != nil {
			return err
		}
		if err := s.db.ExecCAS(ctx, tx, `
			UPDATE airlock_tools
			SET exposed_name = $1, state = 'active', approved_sha256 = $2, approved_descriptor = $3,
				pending_sha256 = '', pending_descriptor = '', injection_signals = '[]',
				approved_by = $4, approved_unix = $5, spec_sealed = $6,
				version = $7, updated_by = $4, updated_unix = $5
			WHERE upstream = $8 AND downstream = $9 AND version = $10`,
			controlplane.ErrToolConflict,
			exposedName, targetSHA, targetDesc, actor, nowUnix, sealed, curVersion+1, upstream, downstream, curVersion); err != nil {
			if isUniqueViolation(err) {
				return controlplane.ErrToolConflict
			}
			return err
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCapabilities)
	})
	if err != nil {
		return controlplane.ToolRecord{}, err
	}
	s.changed()
	return s.GetTool(ctx, upstream, downstream)
}

func (s *CapabilityStore) SetToolState(
	ctx context.Context,
	upstream, downstream string,
	state controlplane.ToolState,
	actor string,
	expectedVersion int64,
) (controlplane.ToolRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if !controlplane.ValidToolState(state) {
		return controlplane.ToolRecord{}, controlplane.ErrToolInvalid
	}
	nowUnix := sqldb.UnixNano(s.now())
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var curVersion int64
		var approvedSHA string
		err := tx.QueryRowContext(ctx, s.db.Rebind(`
			SELECT version, approved_sha256 FROM airlock_tools WHERE upstream = $1 AND downstream = $2`),
			upstream, downstream).Scan(&curVersion, &approvedSHA)
		if errors.Is(err, sql.ErrNoRows) {
			return controlplane.ErrToolNotFound
		}
		if err != nil {
			return err
		}
		if expectedVersion != 0 && curVersion != expectedVersion {
			return controlplane.ErrToolConflict
		}
		if state == controlplane.ToolActive && approvedSHA == "" {
			return fmt.Errorf("%w: cannot activate tool without approved descriptor", controlplane.ErrToolInvalid)
		}
		if err := s.db.ExecCAS(ctx, tx, `
			UPDATE airlock_tools
			SET state = $1, version = $2, updated_by = $3, updated_unix = $4
			WHERE upstream = $5 AND downstream = $6 AND version = $7`,
			controlplane.ErrToolConflict,
			string(state), curVersion+1, actor, nowUnix, upstream, downstream, curVersion); err != nil {
			return err
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCapabilities)
	})
	if err != nil {
		return controlplane.ToolRecord{}, err
	}
	s.changed()
	return s.GetTool(ctx, upstream, downstream)
}

func (s *CapabilityStore) DeleteTool(ctx context.Context, upstream, downstream string) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, s.db.Rebind(`DELETE FROM airlock_tools WHERE upstream = $1 AND downstream = $2`), upstream, downstream)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return controlplane.ErrToolNotFound
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCapabilities)
	})
	if err != nil {
		return err
	}
	s.changed()
	return nil
}
