package sqlstore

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
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

// The review types live in broker, so ingress can serve them.
// ReviewStore is the airlock_tool_reviews table.
type ReviewStore struct {
	db *sqldb.DB
	// Clock stamps discoveries and decisions (nil: time.Now).
	Clock func() time.Time
	// OnChange is called after a commit that may change the pending list
	// (nil: nobody listens). It must not block.
	OnChange func()
}

var _ controlplane.ReviewStore = (*ReviewStore)(nil)

// SetOnChange registers a callback invoked after a commit that may change the pending list.
func (s *ReviewStore) SetOnChange(fn func()) { s.OnChange = fn }

func (s *ReviewStore) changed() {
	if s.OnChange != nil {
		s.OnChange()
	}
}

const (
	// discoverySweepTimeout bounds a whole discovery snapshot commit.
	discoverySweepTimeout = 30 * time.Second
)

// OpenReviews opens the review tables in the shared database, migrating the
// schema first.
func OpenReviews(ctx context.Context, db *sqldb.DB) (*ReviewStore, error) {
	s := &ReviewStore{db: db}
	if err := Migrate(ctx, db); err != nil {
		return nil, err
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
	var added bool
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		// Offline imports can seed an unscanned upstream, but cannot replace a live observation.
		if _, err := tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_discovery (upstream,issued,committed) VALUES ($1,0,0) ON CONFLICT(upstream) DO UPDATE SET issued=airlock_discovery.issued`), upstream); err != nil {
			return err
		}
		var committed int64
		row := tx.QueryRowContext(ctx, s.db.Rebind(`SELECT committed FROM airlock_discovery WHERE upstream=$1`), upstream)
		if err := row.Scan(&committed); err != nil {
			return err
		}
		var err error
		added, err = s.record(ctx, tx, upstream, tool, signals, committed == 0)
		return err
	})
	if err != nil {
		return false, err
	}
	if added {
		s.changed()
	}
	return added, nil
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
		uuid.NewV7().String(), upstream, tool.Name, sum, string(controlplane.ReviewPending), s.now().UnixNano(), string(sig), string(doc))
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return false, err
	} else if n == 1 {
		return true, nil
	}
	res, err = tx.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_tool_reviews
		SET state = $1, discovered_unix = $2, decided_unix = 0, decided_by = '', version = version + 1
		WHERE upstream = $3 AND tool = $4 AND sha256 = $5 AND state = $6`),
		string(controlplane.ReviewPending), s.now().UnixNano(), upstream, tool.Name, sum, string(controlplane.ReviewSuperseded))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

const reviewColumns = `id, upstream, tool, sha256, state, discovered_unix, decided_unix, decided_by, signals, descriptor, version`

func scanReview(row sqldb.RowScanner) (controlplane.ToolReview, error) {
	var e controlplane.ToolReview
	var state, signals, doc string
	var discovered, decided int64
	err := row.Scan(&e.ID, &e.Upstream, &e.Tool, &e.SHA256, &state, &discovered, &decided, &e.DecidedBy, &signals, &doc, &e.Version)
	if err != nil {
		return controlplane.ToolReview{}, err
	}
	e.State, e.Discovered = controlplane.ReviewState(state), time.Unix(0, discovered).UTC()
	if decided != 0 {
		e.Decided = time.Unix(0, decided).UTC()
	}
	if err := json.Unmarshal([]byte(signals), &e.Signals); err != nil {
		return controlplane.ToolReview{}, fmt.Errorf("tool review %s: signals: %w", e.ID, err)
	}
	if err := json.Unmarshal([]byte(doc), &e.Descriptor); err != nil {
		return controlplane.ToolReview{}, fmt.Errorf("tool review %s: descriptor: %w", e.ID, err)
	}
	return e, nil
}

// List returns entries in one state (all states when state is empty),
// grouped by upstream and tool, newest discovery first.
func (s *ReviewStore) List(ctx context.Context, state controlplane.ReviewState) ([]controlplane.ToolReview, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	query, args := `SELECT `+reviewColumns+` FROM airlock_tool_reviews`, []any{}
	if state != "" {
		query += ` WHERE state = $1`
		args = append(args, string(state))
	}
	if state == controlplane.ReviewPending {
		query += ` AND EXISTS (SELECT 1 FROM airlock_current_tools c WHERE c.upstream=airlock_tool_reviews.upstream AND c.tool=airlock_tool_reviews.tool AND c.sha256=airlock_tool_reviews.sha256)`
	}
	rows, err := s.db.QueryContext(ctx, s.db.Rebind(query+` ORDER BY upstream, tool, discovered_unix DESC LIMIT `+
		strconv.Itoa(maxReviewList)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []controlplane.ToolReview
	for rows.Next() {
		e, err := scanReview(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Get returns one entry.
func (s *ReviewStore) Get(ctx context.Context, id string) (controlplane.ToolReview, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	e, err := scanReview(s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT `+reviewColumns+` FROM airlock_tool_reviews WHERE id = $1`), id))
	if errors.Is(err, sql.ErrNoRows) {
		return controlplane.ToolReview{}, controlplane.ErrReviewNotFound
	}
	return e, err
}

// Approve exposes a pending (or previously rejected) descriptor and supersedes the tool's previously
// approved one.
func (s *ReviewStore) Approve(ctx context.Context, id, reviewer string) (controlplane.ToolReview, error) {
	return s.decide(ctx, id, reviewer, controlplane.ReviewApproved, controlplane.ReviewPending, controlplane.ReviewRejected)
}

// Reject withholds a pending descriptor, or withdraws an approved one.
func (s *ReviewStore) Reject(ctx context.Context, id, reviewer string) (controlplane.ToolReview, error) {
	return s.decide(ctx, id, reviewer, controlplane.ReviewRejected, controlplane.ReviewPending, controlplane.ReviewApproved)
}

func (s *ReviewStore) decide(
	ctx context.Context, id, reviewer string, next controlplane.ReviewState, from ...controlplane.ReviewState,
) (controlplane.ToolReview, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var e controlplane.ToolReview
	err := s.db.WithTx(ctx, func(tx *sql.Tx) error {
		var err error
		e, err = s.decideTx(ctx, tx, id, reviewer, next, from...)
		if err != nil {
			return err
		}
		return s.bump(ctx, tx)
	})
	if err != nil {
		return controlplane.ToolReview{}, err
	}
	s.changed()
	return e, nil
}

func (s *ReviewStore) decideTx(
	ctx context.Context,
	tx *sql.Tx,
	id, reviewer string,
	next controlplane.ReviewState,
	from ...controlplane.ReviewState,
) (controlplane.ToolReview, error) {
	e, err := scanReview(tx.QueryRowContext(ctx, s.db.Rebind(`SELECT `+reviewColumns+` FROM airlock_tool_reviews WHERE id = $1`), id))
	if errors.Is(err, sql.ErrNoRows) {
		return controlplane.ToolReview{}, controlplane.ErrReviewNotFound
	}
	if err != nil {
		return controlplane.ToolReview{}, err
	}
	if !slices.Contains(from, e.State) {
		return controlplane.ToolReview{}, controlplane.ErrReviewConflict
	}
	now := s.now()
	if next == controlplane.ReviewApproved {
		// Serialize this decision with snapshot replacement on every replica.
		res, err := tx.ExecContext(
			ctx,
			s.db.Rebind(`UPDATE airlock_discovery SET committed=committed WHERE upstream=$1`),
			e.Upstream,
		)
		if err != nil {
			return controlplane.ToolReview{}, err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return controlplane.ToolReview{}, controlplane.ErrReviewConflict
		}
		var sum string
		err = tx.QueryRowContext(ctx, s.db.Rebind(`SELECT sha256 FROM airlock_current_tools WHERE upstream=$1 AND tool=$2`), e.Upstream, e.Tool).
			Scan(&sum)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && sum != e.SHA256) {
			return controlplane.ToolReview{}, controlplane.ErrReviewConflict
		}
		if err != nil {
			return controlplane.ToolReview{}, err
		}

		if _, err := tx.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_tool_reviews SET state = $1, version = version + 1
			WHERE upstream = $2 AND tool = $3 AND state = $4`),
			string(controlplane.ReviewSuperseded), e.Upstream, e.Tool, string(controlplane.ReviewApproved)); err != nil {
			return controlplane.ToolReview{}, err
		}
	}
	res, err := tx.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_tool_reviews
		SET state = $1, decided_unix = $2, decided_by = $3, version = version + 1
		WHERE id = $4 AND version = $5`),
		string(next), now.UnixNano(), reviewer, id, e.Version)
	if err != nil {
		return controlplane.ToolReview{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return controlplane.ToolReview{}, err
	} else if n != 1 {
		return controlplane.ToolReview{}, controlplane.ErrReviewConflict
	}
	// The caller bumps the revision once per transaction.
	e.State, e.Decided, e.DecidedBy = next, now.UTC(), reviewer
	e.Version++
	return e, nil
}

// Approved returns the approved descriptors. Every entry's fingerprint is
// checked again, so an edited row cannot slip in a schema.
func (s *ReviewStore) Approved(ctx context.Context) ([]controlplane.ToolReview, error) {
	entries, err := s.List(ctx, controlplane.ReviewApproved)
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

// Revision is a database counter bumped in the same transaction as every
// decision or deletion, so it only grows and replicas never depend on their
// clocks to notice a change of the approved set.
func (s *ReviewStore) Revision(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	return ReadRevision(ctx, s.db, "tool_reviews")
}

// bump advances the review revision inside tx.
func (s *ReviewStore) bump(ctx context.Context, tx *sql.Tx) error {
	return BumpRevisionTx(ctx, tx, s.db, "tool_reviews")
}

// maxReviewList bounds one List: the console pages nothing larger.
const maxReviewList = 5000

// deleteBatch ids go per DELETE statement.
const deleteBatch = 500

// Delete removes review records (records no exposure rule matches any more).
func (s *ReviewStore) Delete(ctx context.Context, ids []string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	removed := 0
	for chunk := range slices.Chunk(ids, deleteBatch) {
		args := make([]any, len(chunk))
		marks := make([]string, len(chunk))
		for i, id := range chunk {
			args[i], marks[i] = id, "$"+strconv.Itoa(i+1)
		}
		res, err := tx.ExecContext(ctx, s.db.Rebind(`DELETE FROM airlock_tool_reviews WHERE id IN (`+strings.Join(marks, ",")+`)`), args...)
		if err != nil {
			return 0, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		removed += int(n)
	}
	if removed > 0 {
		if err := s.bump(ctx, tx); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if removed > 0 {
		s.changed()
	}
	return removed, nil
}

// Find returns the record of one exact descriptor version.
func (s *ReviewStore) Find(ctx context.Context, upstream, tool, sha256 string) (controlplane.ToolReview, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	e, err := scanReview(s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT `+reviewColumns+` FROM airlock_tool_reviews
		WHERE upstream = $1 AND tool = $2 AND sha256 = $3`), upstream, tool, sha256))
	if errors.Is(err, sql.ErrNoRows) {
		return controlplane.ToolReview{}, controlplane.ErrReviewNotFound
	}
	return e, err
}
