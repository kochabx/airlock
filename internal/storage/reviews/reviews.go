package storage

// Tool review: reviewed downstream descriptors live in the approval
// database. The gateway discovers the tools exposure rules match, records
// each new or changed descriptor as pending, and exposes only descriptors an
// approver accepted (console or `airlock exports approve`). Nothing is ever
// approved automatically, not even on first sight; only the development
// memory store accepts on discovery.

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"
	"uuid"

	"airlock/internal/broker"
	"airlock/internal/storage/sqldb"
)

// The review types live in broker, so ingress can serve them.
type (
	Review      = broker.ToolReview
	ReviewState = broker.ReviewState
)

const (
	ReviewPending    = broker.ReviewPending
	ReviewApproved   = broker.ReviewApproved
	ReviewRejected   = broker.ReviewRejected
	ReviewSuperseded = broker.ReviewSuperseded
)

var (
	ErrReviewNotFound = broker.ErrReviewNotFound
	ErrReviewConflict = broker.ErrReviewConflict
)

// ReviewStore is the airlock_tool_reviews table.
type ReviewStore struct {
	db *sqldb.DB
	// Clock stamps discoveries and decisions (nil: time.Now).
	Clock func() time.Time
}

const queryTimeout = 5 * time.Second

// OpenReviews migrates the review tables in the shared database.
func OpenReviews(ctx context.Context, db *sqldb.DB) (*ReviewStore, error) {
	s := &ReviewStore{db: db}
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS airlock_tool_reviews (
			id TEXT PRIMARY KEY,
			upstream TEXT NOT NULL,
			tool TEXT NOT NULL,
			sha256 TEXT NOT NULL,
			state TEXT NOT NULL,
			discovered_unix BIGINT NOT NULL,
			decided_unix BIGINT NOT NULL,
			decided_by TEXT NOT NULL,
			signals TEXT NOT NULL,
			descriptor TEXT NOT NULL,
			version BIGINT NOT NULL,
			UNIQUE (upstream, tool, sha256)
		)`,
		`CREATE TABLE IF NOT EXISTS airlock_discovery (upstream TEXT PRIMARY KEY, issued BIGINT NOT NULL, committed BIGINT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS airlock_current_tools (upstream TEXT NOT NULL, tool TEXT NOT NULL, sha256 TEXT NOT NULL, PRIMARY KEY (upstream, tool))`,
		`CREATE INDEX IF NOT EXISTS airlock_tool_reviews_state ON airlock_tool_reviews (state, upstream, tool)`,
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *ReviewStore) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}

// Record stores a discovered descriptor. A descriptor seen for the first
// time is pending; one already known keeps its state, except that a
// superseded descriptor that reappears (a downstream rollback) is pending
// again. It reports whether the descriptor now waits for review because of
// this call.
func (s *ReviewStore) Record(ctx context.Context, upstream string, tool broker.Descriptor, signals []string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	// Offline imports can seed an unscanned upstream, but cannot replace a live observation.
	if _, err = tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_discovery (upstream,issued,committed) VALUES ($1,0,0) ON CONFLICT(upstream) DO UPDATE SET issued=airlock_discovery.issued`), upstream); err != nil {
		return false, err
	}
	var committed int64
	row := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT committed FROM airlock_discovery WHERE upstream=$1`), upstream)
	if err := row.Scan(&committed); err != nil {
		return false, err
	}
	added, err := s.record(ctx, tx, upstream, tool, signals, committed == 0)
	if err != nil {
		return false, err
	}
	return added, tx.Commit()
}

func (s *ReviewStore) record(
	ctx context.Context,
	tx *sql.Tx,
	upstream string,
	tool broker.Descriptor,
	signals []string,
	current bool,
) (bool, error) {
	sum, err := broker.Fingerprint(tool)
	if err != nil {
		return false, err
	}
	if current {
		_, err = tx.ExecContext(
			ctx,
			s.db.Rebind(
				`INSERT INTO airlock_current_tools (upstream,tool,sha256) VALUES ($1,$2,$3) ON CONFLICT(upstream,tool) DO UPDATE SET sha256=excluded.sha256`,
			),
			upstream,
			tool.Name,
			sum,
		)
		if err != nil {
			return false, err
		}
	}
	doc, err := json.Marshal(tool, json.Deterministic(true))
	if err != nil {
		return false, err
	}
	if signals == nil {
		signals = []string{}
	}
	sig, err := json.Marshal(signals)
	if err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_tool_reviews
		(id, upstream, tool, sha256, state, discovered_unix, decided_unix, decided_by, signals, descriptor, version)
		VALUES ($1, $2, $3, $4, $5, $6, 0, '', $7, $8, 1)
		ON CONFLICT (upstream, tool, sha256) DO NOTHING`),
		uuid.NewV7().String(), upstream, tool.Name, sum, string(ReviewPending), s.now().UnixNano(), string(sig), string(doc))
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return true, nil
	}
	res, err = tx.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_tool_reviews
		SET state = $1, discovered_unix = $2, decided_unix = 0, decided_by = '', version = version + 1
		WHERE upstream = $3 AND tool = $4 AND sha256 = $5 AND state = $6`),
		string(ReviewPending), s.now().UnixNano(), upstream, tool.Name, sum, string(ReviewSuperseded))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

const columns = `id, upstream, tool, sha256, state, discovered_unix, decided_unix, decided_by, signals, descriptor, version`

type scanner interface{ Scan(dest ...any) error }

func scan(row scanner) (Review, error) {
	var e Review
	var state, signals, doc string
	var discovered, decided int64
	err := row.Scan(&e.ID, &e.Upstream, &e.Tool, &e.SHA256, &state, &discovered, &decided, &e.DecidedBy, &signals, &doc, &e.Version)
	if err != nil {
		return Review{}, err
	}
	e.State, e.Discovered = ReviewState(state), time.Unix(0, discovered).UTC()
	if decided != 0 {
		e.Decided = time.Unix(0, decided).UTC()
	}
	if err := json.Unmarshal([]byte(signals), &e.Signals); err != nil {
		return Review{}, fmt.Errorf("tool review %s: signals: %w", e.ID, err)
	}
	if err := json.Unmarshal([]byte(doc), &e.Descriptor); err != nil {
		return Review{}, fmt.Errorf("tool review %s: descriptor: %w", e.ID, err)
	}
	return e, nil
}

// List returns entries in one state (all states when state is empty),
// grouped by upstream and tool, newest discovery first.
func (s *ReviewStore) List(ctx context.Context, state ReviewState) ([]Review, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	query, args := `SELECT `+columns+` FROM airlock_tool_reviews`, []any{}
	if state != "" {
		query += ` WHERE state = $1`
		args = append(args, string(state))
	}
	if state == ReviewPending {
		query += ` AND EXISTS (SELECT 1 FROM airlock_current_tools c WHERE c.upstream=airlock_tool_reviews.upstream AND c.tool=airlock_tool_reviews.tool AND c.sha256=airlock_tool_reviews.sha256)`
	}
	rows, err := s.db.QueryContext(ctx, s.db.Rebind(query+` ORDER BY upstream, tool, discovered_unix DESC`), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Review
	for rows.Next() {
		e, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Get returns one entry.
func (s *ReviewStore) Get(ctx context.Context, id string) (Review, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	e, err := scan(s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT `+columns+` FROM airlock_tool_reviews WHERE id = $1`), id))
	if errors.Is(err, sql.ErrNoRows) {
		return Review{}, ErrReviewNotFound
	}
	return e, err
}

// Approve exposes a pending (or previously rejected) descriptor and supersedes the tool's previously
// approved one.
func (s *ReviewStore) Approve(ctx context.Context, id, reviewer string) (Review, error) {
	return s.decide(ctx, id, reviewer, ReviewApproved, ReviewPending, ReviewRejected)
}

// Reject withholds a pending descriptor, or withdraws an approved one.
func (s *ReviewStore) Reject(ctx context.Context, id, reviewer string) (Review, error) {
	return s.decide(ctx, id, reviewer, ReviewRejected, ReviewPending, ReviewApproved)
}

func (s *ReviewStore) decide(ctx context.Context, id, reviewer string, next ReviewState, from ...ReviewState) (Review, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Review{}, err
	}
	defer func() { _ = tx.Rollback() }()
	e, err := s.decideTx(ctx, tx, id, reviewer, next, from...)
	if err != nil {
		return Review{}, err
	}
	return e, tx.Commit()
}

func (s *ReviewStore) decideTx(
	ctx context.Context,
	tx *sql.Tx,
	id, reviewer string,
	next ReviewState,
	from ...ReviewState,
) (Review, error) {
	e, err := scan(tx.QueryRowContext(ctx, s.db.Rebind(`SELECT `+columns+` FROM airlock_tool_reviews WHERE id = $1`), id))
	if errors.Is(err, sql.ErrNoRows) {
		return Review{}, ErrReviewNotFound
	}
	if err != nil {
		return Review{}, err
	}
	if !slices.Contains(from, e.State) {
		return Review{}, ErrReviewConflict
	}
	now := s.now()
	if next == ReviewApproved {
		// Serialize this decision with snapshot replacement on every replica.
		res, err := tx.ExecContext(
			ctx,
			s.db.Rebind(`UPDATE airlock_discovery SET committed=committed WHERE upstream=$1`),
			e.Upstream,
		)
		if err != nil {
			return Review{}, err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return Review{}, ErrReviewConflict
		}
		var sum string
		err = tx.QueryRowContext(ctx, s.db.Rebind(`SELECT sha256 FROM airlock_current_tools WHERE upstream=$1 AND tool=$2`), e.Upstream, e.Tool).
			Scan(&sum)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && sum != e.SHA256) {
			return Review{}, ErrReviewConflict
		}
		if err != nil {
			return Review{}, err
		}

		if _, err := tx.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_tool_reviews SET state = $1, version = version + 1
			WHERE upstream = $2 AND tool = $3 AND state = $4`),
			string(ReviewSuperseded), e.Upstream, e.Tool, string(ReviewApproved)); err != nil {
			return Review{}, err
		}
	}
	res, err := tx.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_tool_reviews
		SET state = $1, decided_unix = $2, decided_by = $3, version = version + 1
		WHERE id = $4 AND version = $5`),
		string(next), now.UnixNano(), reviewer, id, e.Version)
	if err != nil {
		return Review{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return Review{}, ErrReviewConflict
	}
	e.State, e.Decided, e.DecidedBy = next, now.UTC(), reviewer
	e.Version++
	return e, nil
}

// Approved returns the approved descriptors. Every entry's fingerprint is
// checked again, so an edited row cannot slip in a schema.
func (s *ReviewStore) Approved(ctx context.Context) ([]Review, error) {
	entries, err := s.List(ctx, ReviewApproved)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		sum, err := broker.Fingerprint(e.Descriptor)
		if err != nil {
			return nil, err
		}
		if sum != e.SHA256 {
			return nil, fmt.Errorf("tool review %s/%s: fingerprint does not match its descriptor", e.Upstream, e.Tool)
		}
	}
	return entries, nil
}

// Revision changes whenever a decision changes the approved set; replicas
// poll it to know when to re-expand their rules.
func (s *ReviewStore) Revision(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var approved, last int64
	err := s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT
		COALESCE(SUM(CASE WHEN state = $1 THEN 1 ELSE 0 END), 0),
		COALESCE(MAX(decided_unix), 0)
		FROM airlock_tool_reviews`), string(ReviewApproved)).Scan(&approved, &last)
	return fmt.Sprintf("%d:%d", approved, last), err
}

// Delete removes review records (records no exposure rule matches any more).
func (s *ReviewStore) Delete(ctx context.Context, ids []string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	removed := 0
	for _, id := range ids {
		res, err := s.db.ExecContext(ctx, s.db.Rebind(`DELETE FROM airlock_tool_reviews WHERE id = $1`), id)
		if err != nil {
			return removed, err
		}
		n, _ := res.RowsAffected()
		removed += int(n)
	}
	return removed, nil
}

// Find returns the record of one exact descriptor version.
func (s *ReviewStore) Find(ctx context.Context, upstream, tool, sha256 string) (Review, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	e, err := scan(s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT `+columns+` FROM airlock_tool_reviews
		WHERE upstream = $1 AND tool = $2 AND sha256 = $3`), upstream, tool, sha256))
	if errors.Is(err, sql.ErrNoRows) {
		return Review{}, ErrReviewNotFound
	}
	return e, err
}
