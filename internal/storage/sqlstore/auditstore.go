package sqlstore

import (
	"context"
	"encoding/json/v2"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

const (
	// auditQueryTimeout bounds one write or search.
	auditQueryTimeout = 10 * time.Second
	// sweepTimeout bounds one pruning batch.
	sweepTimeout = 30 * time.Second
	// pruneBatch rows go per DELETE, so retention never holds a long lock
	// or one huge transaction.
	pruneBatch = 5000
)

// AuditStore keeps audit events in the shared database so the console can
// search them on any replica, with or without a local audit file.
type AuditStore struct {
	db *sqldb.DB
}

var _ broker.AuditStore = (*AuditStore)(nil)

// OpenAudit opens the audit table in db, migrating the schema first.
func OpenAudit(ctx context.Context, db *sqldb.DB) (*AuditStore, error) {
	if err := Migrate(ctx, db); err != nil {
		return nil, err
	}
	return &AuditStore{db: db}, nil
}

func (s *AuditStore) Write(ctx context.Context, event broker.AuditEvent) error {
	document, err := json.Marshal(event)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, auditQueryTimeout)
	defer cancel()
	_, err = s.db.ExecContext(ctx, s.db.Rebind(
		`INSERT INTO airlock_audit (time_ns, trace_id, tool, principal, result, plan_id, document)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`),
		event.Time.UnixNano(), event.TraceID, event.Tool, event.Principal, event.Result, event.PlanID, string(document),
	)
	return err
}

// MaxSearch caps one search, whatever the query asks for.
const MaxSearch = 1000

func buildAuditWhere(q broker.AuditQuery) (string, []any) {
	var where []string
	var args []any
	// add binds one more argument as the next $n.
	add := func(cond string, arg any) {
		args = append(args, arg)
		where = append(where, cond+" $"+strconv.Itoa(len(args)))
	}
	// A fixed column order keeps the statement text stable, so PostgreSQL
	// reuses its plan.
	for _, f := range []struct{ column, value string }{
		{"trace_id", q.TraceID}, {"tool", q.Tool}, {"principal", q.Subject}, {"result", q.Outcome}, {"plan_id", q.PlanID},
	} {
		if f.value != "" {
			add(f.column+" =", f.value)
		}
	}
	if !q.Since.IsZero() {
		add("time_ns >=", q.Since.UnixNano())
	}
	if !q.Until.IsZero() {
		add("time_ns <", q.Until.UnixNano())
	}
	if q.HidePre {
		where = append(where, "result != 'planned' AND result NOT LIKE '%!_intent' ESCAPE '!'")
	}
	if len(where) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(where, " AND "), args
}

// Search returns the newest events that q matches, at most q.Limit
// (0 or more than MaxSearch: MaxSearch), oldest first.
func (s *AuditStore) Search(ctx context.Context, q broker.AuditQuery) ([]broker.AuditEvent, error) {
	whereClause, args := buildAuditWhere(q)
	query := "SELECT document FROM airlock_audit" + whereClause
	key := "rowid"
	if s.db.Postgres() {
		key = "id"
	}
	query += " ORDER BY time_ns DESC, " + key + " DESC"
	limit := q.Limit
	if limit <= 0 || limit > MaxSearch {
		limit = MaxSearch
	}
	query += " LIMIT " + strconv.Itoa(limit)
	ctx, cancel := context.WithTimeout(ctx, auditQueryTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, s.db.Rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []broker.AuditEvent
	for rows.Next() {
		var document string
		if err := rows.Scan(&document); err != nil {
			return nil, err
		}
		var event broker.AuditEvent
		if err := json.Unmarshal([]byte(document), &event); err != nil {
			return nil, err
		}
		out = append(out, event)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return out, nil
}

// SearchPage returns a paginated slice of matching events (oldest first within the page)
// along with total match count and whether more events follow.
func (s *AuditStore) SearchPage(ctx context.Context, q broker.AuditQuery) (broker.AuditPage, error) {
	whereClause, args := buildAuditWhere(q)
	limit := q.Limit
	if limit <= 0 || limit > MaxSearch {
		limit = MaxSearch
	}
	offset := max(q.Offset, 0)

	ctx, cancel := context.WithTimeout(ctx, auditQueryTimeout)
	defer cancel()

	var total int
	countQuery := "SELECT COUNT(*) FROM airlock_audit" + whereClause
	if err := s.db.QueryRowContext(ctx, s.db.Rebind(countQuery), args...).Scan(&total); err != nil {
		return broker.AuditPage{}, err
	}
	if offset >= total {
		return broker.AuditPage{Events: []broker.AuditEvent{}, Total: total}, nil
	}

	key := "rowid"
	if s.db.Postgres() {
		key = "id"
	}
	query := "SELECT document FROM airlock_audit" + whereClause +
		" ORDER BY time_ns DESC, " + key + " DESC LIMIT " + strconv.Itoa(limit) + " OFFSET " + strconv.Itoa(offset)
	rows, err := s.db.QueryContext(ctx, s.db.Rebind(query), args...)
	if err != nil {
		return broker.AuditPage{}, err
	}
	defer rows.Close()
	var out []broker.AuditEvent
	for rows.Next() {
		var document string
		if err := rows.Scan(&document); err != nil {
			return broker.AuditPage{}, err
		}
		var event broker.AuditEvent
		if err := json.Unmarshal([]byte(document), &event); err != nil {
			return broker.AuditPage{}, err
		}
		out = append(out, event)
	}
	if err := rows.Err(); err != nil {
		return broker.AuditPage{}, err
	}
	slices.Reverse(out)
	return broker.AuditPage{
		Events: out,
		Total:  total,
	}, nil
}

// Summarize aggregates audit events in [since, until) into fixed time buckets.
func (s *AuditStore) Summarize(ctx context.Context, since, until time.Time, buckets int) (broker.AuditSummary, error) {
	acc := broker.NewAuditSummaryAccumulator(since, until, buckets)
	ctx, cancel := context.WithTimeout(ctx, auditQueryTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(
		ctx,
		s.db.Rebind(`SELECT document FROM airlock_audit WHERE time_ns >= $1 AND time_ns < $2`),
		since.UnixNano(),
		until.UnixNano(),
	)
	if err != nil {
		return broker.AuditSummary{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var document string
		if err := rows.Scan(&document); err != nil {
			return broker.AuditSummary{}, err
		}
		var event broker.AuditEvent
		if err := json.Unmarshal([]byte(document), &event); err != nil {
			return broker.AuditSummary{}, err
		}
		acc.Add(event)
	}
	if err := rows.Err(); err != nil {
		return broker.AuditSummary{}, err
	}
	return acc.Build(), nil
}

// Prune deletes events older than before, pruneBatch rows at a time, and
// reports how many went.
func (s *AuditStore) Prune(ctx context.Context, before time.Time) (int64, error) {
	key := "rowid"
	if s.db.Postgres() {
		key = "id"
	}
	query := s.db.Rebind(`DELETE FROM airlock_audit WHERE ` + key + ` IN (SELECT ` + key +
		` FROM airlock_audit WHERE time_ns < $1 LIMIT ` + strconv.Itoa(pruneBatch) + `)`)
	var total int64
	for {
		n, err := s.pruneOnce(ctx, query, before)
		total += n
		if err != nil || n < pruneBatch {
			return total, err
		}
		if err := ctx.Err(); err != nil {
			return total, err
		}
	}
}

func (s *AuditStore) pruneOnce(ctx context.Context, query string, before time.Time) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, sweepTimeout)
	defer cancel()
	result, err := s.db.ExecContext(ctx, query, before.UnixNano())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
