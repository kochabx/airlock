package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

const (
	sealKindTool   = "tool"
	emptyJSONArray = "[]"
	toolSelectCols = `upstream, downstream, exposed_name, state, approved_sha256, approved_descriptor,
		pending_sha256, pending_descriptor, injection_signals, approved_by, approved_unix,
		discovered_unix, spec_sealed, version, updated_by, updated_unix`
)

func (s *CatalogStore) ListTools(ctx context.Context, upstream string, state controlplane.ToolState) ([]controlplane.ToolRecord, error) {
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
	query := `SELECT ` + toolSelectCols + ` FROM airlock_tools`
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

func (s *CatalogStore) GetTool(ctx context.Context, upstream, downstream string) (controlplane.ToolRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	row := s.db.QueryRowContext(ctx, s.db.Rebind(
		`SELECT `+toolSelectCols+` FROM airlock_tools WHERE upstream = $1 AND downstream = $2`),
		upstream, downstream)
	rec, err := s.scanTool(row)
	if errors.Is(err, sql.ErrNoRows) {
		return controlplane.ToolRecord{}, controlplane.ErrToolNotFound
	}
	return rec, err
}

func (s *CatalogStore) scanTool(sc sqldb.RowScanner) (controlplane.ToolRecord, error) {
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
	if err := s.openJSON(sealKindTool, toolKey(rec.Upstream, rec.Downstream), specSealed, &rec.Spec); err != nil {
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

func (s *CatalogStore) UpsertToolSpec(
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
	sealed, err := s.sealJSON(sealKindTool, toolKey(upstream, downstream), spec)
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
				VALUES ($1, $2, $3, $4, $5, $6, 1, $7, $5)`),
				upstream, downstream, exposedName, string(controlplane.ToolDiscovered), nowUnix, sealed, actor); err != nil {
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
			return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCatalog)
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

func isBatchItemError(err error) bool {
	return errors.Is(err, controlplane.ErrToolNotFound) ||
		errors.Is(err, controlplane.ErrToolConflict) ||
		errors.Is(err, controlplane.ErrToolInvalid)
}

func (s *CatalogStore) approveToolTx(
	ctx context.Context,
	tx *sql.Tx,
	item controlplane.BatchToolItem,
	spec *controlplane.ToolSpec,
	prepare func(controlplane.ToolSpec) (controlplane.ToolSpec, error),
	actor string,
	now time.Time,
	nowUnix int64,
) (controlplane.ToolRecord, error) {
	var curVersion, discoveredUnix int64
	var exposedName, approvedSHA, approvedDesc, pendingSHA, pendingDesc, specSealed string
	err := tx.QueryRowContext(ctx, s.db.Rebind(`
		SELECT version, exposed_name, approved_sha256, approved_descriptor, pending_sha256, pending_descriptor, discovered_unix, spec_sealed
		FROM airlock_tools WHERE upstream = $1 AND downstream = $2`),
		item.Upstream, item.Downstream).
		Scan(&curVersion, &exposedName, &approvedSHA, &approvedDesc, &pendingSHA, &pendingDesc, &discoveredUnix, &specSealed)
	if errors.Is(err, sql.ErrNoRows) {
		return controlplane.ToolRecord{}, controlplane.ErrToolNotFound
	}
	if err != nil {
		return controlplane.ToolRecord{}, err
	}
	if item.Version != 0 && curVersion != item.Version {
		return controlplane.ToolRecord{}, controlplane.ErrToolConflict
	}
	targetSHA := pendingSHA
	targetDesc := pendingDesc
	if targetSHA == "" {
		targetSHA = approvedSHA
		targetDesc = approvedDesc
	}
	if targetSHA == "" {
		return controlplane.ToolRecord{}, fmt.Errorf("%w: tool %s/%s has no discovered descriptor to approve", controlplane.ErrToolInvalid, item.Upstream, item.Downstream)
	}
	if item.SHA256 != "" && item.SHA256 != targetSHA {
		return controlplane.ToolRecord{}, controlplane.ErrToolConflict
	}

	var finalSpec controlplane.ToolSpec
	if spec != nil {
		finalSpec = *spec
	} else if err := s.openJSON(sealKindTool, toolKey(item.Upstream, item.Downstream), specSealed, &finalSpec); err != nil {
		return controlplane.ToolRecord{}, err
	}
	if prepare != nil {
		finalSpec, err = prepare(finalSpec)
		if err != nil {
			if !isBatchItemError(err) {
				err = fmt.Errorf("%w: %w", controlplane.ErrToolInvalid, err)
			}
			return controlplane.ToolRecord{}, err
		}
	}
	newExposed := exposedName
	if finalSpec.ExposedName != "" {
		newExposed = finalSpec.ExposedName
	} else {
		finalSpec.ExposedName = exposedName
	}
	if newExposed != exposedName {
		var dummy int
		err := tx.QueryRowContext(ctx, s.db.Rebind(`
			SELECT 1 FROM airlock_tools WHERE exposed_name = $1 AND NOT (upstream = $2 AND downstream = $3)`),
			newExposed, item.Upstream, item.Downstream).Scan(&dummy)
		if err == nil {
			return controlplane.ToolRecord{}, controlplane.ErrToolConflict
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return controlplane.ToolRecord{}, err
		}
	}
	sealed, err := s.sealJSON(sealKindTool, toolKey(item.Upstream, item.Downstream), finalSpec)
	if err != nil {
		return controlplane.ToolRecord{}, err
	}
	var desc broker.Descriptor
	if targetDesc != "" {
		if err := json.Unmarshal([]byte(targetDesc), &desc); err != nil {
			return controlplane.ToolRecord{}, err
		}
	}
	if err := s.db.ExecCAS(ctx, tx, `
		UPDATE airlock_tools
		SET exposed_name = $1, state = $2, approved_sha256 = $3, approved_descriptor = $4,
			pending_sha256 = '', pending_descriptor = '', injection_signals = $5,
			approved_by = $6, approved_unix = $7, spec_sealed = $8,
			version = $9, updated_by = $6, updated_unix = $7
		WHERE upstream = $10 AND downstream = $11 AND version = $12`,
		controlplane.ErrToolConflict,
		newExposed, string(controlplane.ToolActive), targetSHA, targetDesc, emptyJSONArray, actor, nowUnix, sealed, curVersion+1, item.Upstream, item.Downstream, curVersion); err != nil {
		if isUniqueViolation(err) {
			return controlplane.ToolRecord{}, controlplane.ErrToolConflict
		}
		return controlplane.ToolRecord{}, err
	}
	return controlplane.ToolRecord{
		Upstream:           item.Upstream,
		Downstream:         item.Downstream,
		ExposedName:        newExposed,
		State:              controlplane.ToolActive,
		ApprovedSHA256:     targetSHA,
		ApprovedDescriptor: desc,
		ApprovedBy:         actor,
		ApprovedAt:         now,
		DiscoveredAt:       sqldb.FromUnixNano(discoveredUnix),
		Spec:               finalSpec,
		Version:            curVersion + 1,
		UpdatedBy:          actor,
		UpdatedAt:          now,
	}, nil
}

func (s *CatalogStore) ApproveTool(
	ctx context.Context,
	upstream, downstream, expectedSHA256 string,
	spec *controlplane.ToolSpec,
	actor string,
	expectedVersion int64,
) (controlplane.ToolRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	now := s.now()
	nowUnix := sqldb.UnixNano(now)
	item := controlplane.BatchToolItem{
		Upstream:   upstream,
		Downstream: downstream,
		SHA256:     expectedSHA256,
		Version:    expectedVersion,
	}
	var rec controlplane.ToolRecord
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var err error
		rec, err = s.approveToolTx(ctx, tx, item, spec, nil, actor, now, nowUnix)
		if err != nil {
			return err
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCatalog)
	})
	if err != nil {
		return controlplane.ToolRecord{}, err
	}
	s.changed()
	return rec, nil
}

func (s *CatalogStore) BatchApproveTools(
	ctx context.Context,
	items []controlplane.BatchToolItem,
	actor string,
	prepare func(controlplane.ToolSpec) (controlplane.ToolSpec, error),
) ([]controlplane.ToolRecord, []controlplane.BatchToolFailure, error) {
	ctx, cancel := context.WithTimeout(ctx, discoverySweepTimeout)
	defer cancel()
	now := s.now()
	nowUnix := sqldb.UnixNano(now)
	approved := make([]controlplane.ToolRecord, 0, len(items))
	failed := make([]controlplane.BatchToolFailure, 0)

	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		approved = approved[:0]
		failed = failed[:0]
		for _, item := range items {
			rec, err := s.approveToolTx(ctx, tx, item, nil, prepare, actor, now, nowUnix)
			if err != nil {
				if isBatchItemError(err) {
					failed = append(failed, controlplane.BatchToolFailure{
						Upstream:   item.Upstream,
						Downstream: item.Downstream,
						Error:      err.Error(),
					})
					continue
				}
				return err
			}
			approved = append(approved, rec)
		}
		if len(approved) > 0 {
			return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCatalog)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if len(approved) > 0 {
		s.changed()
	}
	return approved, failed, nil
}

func (s *CatalogStore) setToolStateTx(
	ctx context.Context,
	tx *sql.Tx,
	item controlplane.BatchToolItem,
	state controlplane.ToolState,
	actor string,
	now time.Time,
	nowUnix int64,
) (controlplane.ToolRecord, error) {
	row := tx.QueryRowContext(ctx, s.db.Rebind(
		`SELECT `+toolSelectCols+` FROM airlock_tools WHERE upstream = $1 AND downstream = $2`),
		item.Upstream, item.Downstream)
	rec, err := s.scanTool(row)
	if errors.Is(err, sql.ErrNoRows) {
		return controlplane.ToolRecord{}, controlplane.ErrToolNotFound
	}
	if err != nil {
		return controlplane.ToolRecord{}, err
	}
	if item.Version != 0 && rec.Version != item.Version {
		return controlplane.ToolRecord{}, controlplane.ErrToolConflict
	}
	if state == controlplane.ToolActive && rec.ApprovedSHA256 == "" {
		return controlplane.ToolRecord{}, fmt.Errorf("%w: cannot activate tool without approved descriptor", controlplane.ErrToolInvalid)
	}
	if err := s.db.ExecCAS(ctx, tx, `
		UPDATE airlock_tools
		SET state = $1, version = $2, updated_by = $3, updated_unix = $4
		WHERE upstream = $5 AND downstream = $6 AND version = $7`,
		controlplane.ErrToolConflict,
		string(state), rec.Version+1, actor, nowUnix, item.Upstream, item.Downstream, rec.Version); err != nil {
		return controlplane.ToolRecord{}, err
	}
	rec.State = state
	rec.Version++
	rec.UpdatedBy = actor
	rec.UpdatedAt = now
	return rec, nil
}

func (s *CatalogStore) SetToolState(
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
	now := s.now()
	nowUnix := sqldb.UnixNano(now)
	item := controlplane.BatchToolItem{
		Upstream:   upstream,
		Downstream: downstream,
		Version:    expectedVersion,
	}
	var rec controlplane.ToolRecord
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var err error
		rec, err = s.setToolStateTx(ctx, tx, item, state, actor, now, nowUnix)
		if err != nil {
			return err
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCatalog)
	})
	if err != nil {
		return controlplane.ToolRecord{}, err
	}
	s.changed()
	return rec, nil
}

func (s *CatalogStore) BatchSetToolState(
	ctx context.Context,
	items []controlplane.BatchToolItem,
	state controlplane.ToolState,
	actor string,
) ([]controlplane.ToolRecord, []controlplane.BatchToolFailure, error) {
	ctx, cancel := context.WithTimeout(ctx, discoverySweepTimeout)
	defer cancel()
	if !controlplane.ValidToolState(state) {
		return nil, nil, controlplane.ErrToolInvalid
	}
	now := s.now()
	nowUnix := sqldb.UnixNano(now)
	updated := make([]controlplane.ToolRecord, 0, len(items))
	failed := make([]controlplane.BatchToolFailure, 0)

	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		updated = updated[:0]
		failed = failed[:0]
		for _, item := range items {
			rec, err := s.setToolStateTx(ctx, tx, item, state, actor, now, nowUnix)
			if err != nil {
				if isBatchItemError(err) {
					failed = append(failed, controlplane.BatchToolFailure{
						Upstream:   item.Upstream,
						Downstream: item.Downstream,
						Error:      err.Error(),
					})
					continue
				}
				return err
			}
			updated = append(updated, rec)
		}
		if len(updated) > 0 {
			return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCatalog)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if len(updated) > 0 {
		s.changed()
	}
	return updated, failed, nil
}

func (s *CatalogStore) DeleteTool(ctx context.Context, upstream, downstream string) error {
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
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCatalog)
	})
	if err != nil {
		return err
	}
	s.changed()
	return nil
}
