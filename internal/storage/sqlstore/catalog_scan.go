package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func (s *CatalogStore) BeginScan(ctx context.Context, upstream string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var seq int64
	err := s.db.QueryRowContext(ctx, s.db.Rebind(`INSERT INTO airlock_discovery(upstream,issued,committed) VALUES ($1,1,0)
 ON CONFLICT(upstream) DO UPDATE SET issued=airlock_discovery.issued+1 RETURNING issued`), upstream).Scan(&seq)
	return seq, err
}

type scannedToolRow struct {
	current controlplane.ToolScanCurrent
	version int64
}

func (s *CatalogStore) loadWildcardSeed(ctx context.Context, tx *sql.Tx, upstream string) (*controlplane.ToolSpec, error) {
	var raw string
	err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT value FROM airlock_meta WHERE key = $1`),
		controlplane.SeedDefaultMetaPrefix+upstream).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var spec controlplane.ToolSpec
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		return nil, err
	}
	return &spec, nil
}

func (s *CatalogStore) loadScanRows(ctx context.Context, tx *sql.Tx, upstream string) (map[string]scannedToolRow, error) {
	rows, err := tx.QueryContext(ctx, s.db.Rebind(`
		SELECT downstream, state, approved_sha256, pending_sha256, spec_sealed, version
		FROM airlock_tools WHERE upstream = $1`), upstream)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	existing := make(map[string]scannedToolRow)
	for rows.Next() {
		var downstream, stateStr, approvedSHA, pendingSHA, specSealed string
		var version int64
		if err := rows.Scan(&downstream, &stateStr, &approvedSHA, &pendingSHA, &specSealed, &version); err != nil {
			return nil, err
		}
		state := controlplane.ToolState(stateStr)
		var seedAutoApprove bool
		if state == controlplane.ToolDiscovered && approvedSHA == "" && specSealed != "" {
			var spec controlplane.ToolSpec
			if err := s.openJSON(sealKindTool, toolKey(upstream, downstream), specSealed, &spec); err == nil {
				seedAutoApprove = spec.AutoApproveFirst
			}
		}
		existing[downstream] = scannedToolRow{
			current: controlplane.ToolScanCurrent{
				State:           state,
				ApprovedSHA256:  approvedSHA,
				PendingSHA256:   pendingSHA,
				SeedAutoApprove: seedAutoApprove,
			},
			version: version,
		}
	}
	return existing, rows.Err()
}

func (s *CatalogStore) CommitScan(
	ctx context.Context,
	upstream string,
	seq int64,
	tools []broker.Descriptor,
	signals func(broker.Descriptor) []string,
	autoApprove bool,
) (added, drifted, approved int, err error) {
	ctx, cancel := context.WithTimeout(ctx, discoverySweepTimeout)
	defer cancel()
	nowUnix := sqldb.UnixNano(s.now())
	var changedCatalog bool
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(
			ctx,
			s.db.Rebind(`UPDATE airlock_discovery SET committed=$1 WHERE upstream=$2 AND committed<$3 AND issued >= $4`),
			seq, upstream, seq, seq,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		existing, err := s.loadScanRows(ctx, tx, upstream)
		if err != nil {
			return err
		}
		wildcardSpec, err := s.loadWildcardSeed(ctx, tx, upstream)
		if err != nil {
			return err
		}
		for _, d := range tools {
			sha, err := broker.Fingerprint(d)
			if err != nil {
				return err
			}
			var cur *controlplane.ToolScanCurrent
			var curVersion int64
			if row, ok := existing[d.Name]; ok {
				c := row.current
				cur = &c
				curVersion = row.version
			}
			outcome := controlplane.EvaluateToolScan(sha, cur, autoApprove)
			if outcome.Action == controlplane.ToolScanNone {
				continue
			}
			descRaw, err := json.Marshal(d)
			if err != nil {
				return err
			}
			var sigs []string
			if signals != nil {
				sigs = signals(d)
			}
			if sigs == nil {
				sigs = []string{}
			}
			if outcome.Action == controlplane.ToolScanApproveSeed && len(sigs) > 0 {
				outcome = controlplane.ToolScanOutcome{Action: controlplane.ToolScanUpdatePending, Added: 1}
			}
			var insertSpec *controlplane.ToolSpec
			var insertActor string
			if outcome.Action == controlplane.ToolScanInsertDiscovered && wildcardSpec != nil {
				spec := *wildcardSpec
				spec.ExposedName = upstream + "." + d.Name
				if spec.Access == "" {
					spec.Access = string(broker.AccessRead)
				}
				insertSpec = &spec
				if wildcardSpec.AutoApproveFirst && len(sigs) == 0 {
					outcome = controlplane.ToolScanOutcome{Action: controlplane.ToolScanInsertActive, Approved: 1, ChangedCatalog: true}
					insertActor = "bootstrap"
				}
			}
			sigsRaw, err := json.Marshal(sigs)
			if err != nil {
				return err
			}
			if err := s.applyScanOutcome(ctx, tx, upstream, d.Name, sha, string(descRaw), string(sigsRaw), nowUnix, curVersion, outcome, insertSpec, insertActor); err != nil {
				return err
			}
			added += outcome.Added
			drifted += outcome.Drifted
			approved += outcome.Approved
			if outcome.ChangedCatalog {
				changedCatalog = true
			}
		}
		if changedCatalog {
			return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainCatalog)
		}
		return nil
	})
	if err != nil {
		return 0, 0, 0, err
	}
	if added > 0 || drifted > 0 || approved > 0 || changedCatalog {
		s.changed()
	}
	return added, drifted, approved, nil
}

func (s *CatalogStore) applyScanOutcome(
	ctx context.Context,
	tx *sql.Tx,
	upstream, downstream, sha, descRaw, sigsRaw string,
	nowUnix, curVersion int64,
	outcome controlplane.ToolScanOutcome,
	insertSpec *controlplane.ToolSpec,
	insertActor string,
) error {
	switch outcome.Action {
	case controlplane.ToolScanInsertActive:
		exposedName := upstream + "." + downstream
		spec := controlplane.ToolSpec{ExposedName: exposedName, Access: string(broker.AccessRead)}
		if insertSpec != nil {
			spec = *insertSpec
			if spec.ExposedName != "" {
				exposedName = spec.ExposedName
			}
		}
		actor := "development-mode"
		if insertActor != "" {
			actor = insertActor
		}
		sealed, err := s.sealJSON("tool", toolKey(upstream, downstream), spec)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.db.Rebind(`
			INSERT INTO airlock_tools
			(upstream, downstream, exposed_name, state, approved_sha256, approved_descriptor,
			 injection_signals, approved_by, approved_unix, discovered_unix, spec_sealed, version, updated_by, updated_unix)
			VALUES ($1, $2, $3, 'active', $4, $5, $6, $7, $8, $8, $9, 1, $7, $8)`),
			upstream, downstream, exposedName, sha, descRaw, sigsRaw, actor, nowUnix, sealed)
		return err
	case controlplane.ToolScanInsertDiscovered:
		exposedName := upstream + "." + downstream
		spec := controlplane.ToolSpec{ExposedName: exposedName}
		if insertSpec != nil {
			spec = *insertSpec
			if spec.ExposedName != "" {
				exposedName = spec.ExposedName
			}
		}
		sealed, err := s.sealJSON("tool", toolKey(upstream, downstream), spec)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.db.Rebind(`
			INSERT INTO airlock_tools
			(upstream, downstream, exposed_name, state, pending_sha256, pending_descriptor,
			 injection_signals, discovered_unix, spec_sealed, version, updated_unix)
			VALUES ($1, $2, $3, 'discovered', $4, $5, $6, $7, $8, 1, $7)`),
			upstream, downstream, exposedName, sha, descRaw, sigsRaw, nowUnix, sealed)
		return err
	case controlplane.ToolScanApproveSeed:
		_, err := tx.ExecContext(ctx, s.db.Rebind(`
			UPDATE airlock_tools
			SET state = 'active', approved_sha256 = $1, approved_descriptor = $2,
				pending_sha256 = '', pending_descriptor = '', injection_signals = '[]',
				approved_by = 'bootstrap', approved_unix = $3,
				version = $4, updated_by = 'bootstrap', updated_unix = $3
			WHERE upstream = $5 AND downstream = $6`),
			sha, descRaw, nowUnix, curVersion+1, upstream, downstream)
		return err
	case controlplane.ToolScanClearPending:
		_, err := tx.ExecContext(ctx, s.db.Rebind(`
			UPDATE airlock_tools SET pending_sha256 = '', pending_descriptor = '', injection_signals = '[]'
			WHERE upstream = $1 AND downstream = $2`), upstream, downstream)
		return err
	case controlplane.ToolScanApproveDrift:
		_, err := tx.ExecContext(ctx, s.db.Rebind(`
			UPDATE airlock_tools
			SET approved_sha256 = $1, approved_descriptor = $2, pending_sha256 = '', pending_descriptor = '',
				injection_signals = $3, approved_by = 'development-mode', approved_unix = $4,
				version = $5, updated_by = 'development-mode', updated_unix = $4
			WHERE upstream = $6 AND downstream = $7`),
			sha, descRaw, sigsRaw, nowUnix, curVersion+1, upstream, downstream)
		return err
	case controlplane.ToolScanMarkDrifted:
		_, err := tx.ExecContext(ctx, s.db.Rebind(`
			UPDATE airlock_tools
			SET state = 'drifted', pending_sha256 = $1, pending_descriptor = $2,
				injection_signals = $3, version = $4, updated_unix = $5
			WHERE upstream = $6 AND downstream = $7`),
			sha, descRaw, sigsRaw, curVersion+1, nowUnix, upstream, downstream)
		return err
	case controlplane.ToolScanRestoreActive:
		_, err := tx.ExecContext(ctx, s.db.Rebind(`
			UPDATE airlock_tools
			SET state = 'active', pending_sha256 = '', pending_descriptor = '',
				injection_signals = '[]', version = $1, updated_unix = $2
			WHERE upstream = $3 AND downstream = $4`),
			curVersion+1, nowUnix, upstream, downstream)
		return err
	case controlplane.ToolScanUpdatePending:
		_, err := tx.ExecContext(ctx, s.db.Rebind(`
			UPDATE airlock_tools
			SET pending_sha256 = $1, pending_descriptor = $2, injection_signals = $3,
				version = $4, updated_unix = $5
			WHERE upstream = $6 AND downstream = $7`),
			sha, descRaw, sigsRaw, curVersion+1, nowUnix, upstream, downstream)
		return err
	case controlplane.ToolScanReopenRejected:
		_, err := tx.ExecContext(ctx, s.db.Rebind(`
			UPDATE airlock_tools
			SET state = 'discovered', pending_sha256 = $1, pending_descriptor = $2,
				injection_signals = $3, version = $4, updated_unix = $5
			WHERE upstream = $6 AND downstream = $7`),
			sha, descRaw, sigsRaw, curVersion+1, nowUnix, upstream, downstream)
		return err
	default:
		return nil
	}
}
