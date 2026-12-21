package sqlstore

import (
	"context"
	"database/sql"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
)

// BeginScan allocates an upstream-local sequence before the first page is read.
func (s *ReviewStore) BeginScan(ctx context.Context, upstream string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var seq int64
	err := s.db.QueryRowContext(ctx, s.db.Rebind(`INSERT INTO airlock_discovery(upstream,issued,committed) VALUES ($1,1,0)
 ON CONFLICT(upstream) DO UPDATE SET issued=airlock_discovery.issued+1 RETURNING issued`), upstream).Scan(&seq)
	return seq, err
}

// CommitScan publishes a complete, rule-filtered snapshot and its review
// records atomically. It returns how many descriptors were new; approve
// (nil: none) accepts some of them at once, and approved counts those.
func (s *ReviewStore) CommitScan(
	ctx context.Context,
	upstream string,
	seq int64,
	tools []broker.Descriptor,
	signals func(broker.Descriptor) []string,
	approve func(broker.Descriptor) bool,
) (added, approved int, err error) {
	ctx, cancel := context.WithTimeout(ctx, discoverySweepTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(
		ctx,
		s.db.Rebind(`UPDATE airlock_discovery SET committed=$1 WHERE upstream=$2 AND committed<$3 AND issued >= $4`),
		seq,
		upstream,
		seq,
		seq,
	)
	if err != nil {
		return 0, 0, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return 0, 0, err
	}
	// The pending list shows only descriptors still current, so a snapshot
	// that drops one changes it as much as a new discovery does.
	before, err := s.pendingCurrent(ctx, tx, upstream)
	if err != nil {
		return 0, 0, err
	}
	if _, err = tx.ExecContext(ctx, s.db.Rebind(`DELETE FROM airlock_current_tools WHERE upstream=$1`), upstream); err != nil {
		return 0, 0, err
	}
	for _, d := range tools {
		fresh, err := s.record(ctx, tx, upstream, d, signals(d), true)
		if err != nil {
			return 0, 0, err
		}
		if !fresh {
			continue
		}
		added++
		if approve == nil || !approve(d) {
			continue
		}
		var id string
		err = tx.QueryRowContext(ctx, s.db.Rebind(`SELECT r.id FROM airlock_tool_reviews r JOIN airlock_current_tools c ON r.upstream=c.upstream AND r.tool=c.tool AND r.sha256=c.sha256 WHERE c.upstream=$1 AND c.tool=$2`), upstream, d.Name).
			Scan(&id)
		if err != nil {
			return 0, 0, err
		}
		if _, err = s.decideTx(ctx, tx, id, "development-mode", controlplane.ReviewApproved, controlplane.ReviewPending); err != nil {
			return 0, 0, err
		}
		approved++
	}
	after, err := s.pendingCurrent(ctx, tx, upstream)
	if err != nil {
		return 0, 0, err
	}
	// One revision step for the whole scanReview, however many it approved.
	if approved > 0 {
		if err := s.bump(ctx, tx); err != nil {
			return 0, 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	if added > 0 || before != after {
		s.changed()
	}
	return added, approved, nil
}

// pendingCurrent counts upstream's pending descriptors that are current.
func (s *ReviewStore) pendingCurrent(ctx context.Context, tx *sql.Tx, upstream string) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT COUNT(*) FROM airlock_tool_reviews r JOIN airlock_current_tools c
 ON c.upstream=r.upstream AND c.tool=r.tool AND c.sha256=r.sha256 WHERE r.upstream=$1 AND r.state=$2`),
		upstream, string(controlplane.ReviewPending)).Scan(&n)
	return n, err
}
