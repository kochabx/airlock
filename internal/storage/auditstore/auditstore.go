package storage

import (
	"airlock/internal/audit"
	"context"
	"encoding/json/v2"
	"slices"
	"strconv"
	"strings"
	"time"

	"airlock/internal/storage/sqldb"
)

// Store keeps audit events in the shared database so the console can
// search them on any replica, with or without a local audit file.
type AuditStore struct {
	db *sqldb.DB
}

// OpenAudit creates the audit table in db.
func OpenAudit(ctx context.Context, db *sqldb.DB) (*AuditStore, error) {
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS airlock_audit (
			time_ns BIGINT NOT NULL,
			trace_id TEXT NOT NULL,
			tool TEXT NOT NULL,
			principal TEXT NOT NULL,
			result TEXT NOT NULL,
			plan_id TEXT NOT NULL,
			document TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS airlock_audit_time ON airlock_audit (time_ns)`,
		`CREATE INDEX IF NOT EXISTS airlock_audit_trace ON airlock_audit (trace_id)`,
		`CREATE INDEX IF NOT EXISTS airlock_audit_principal ON airlock_audit (principal, time_ns)`,
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return nil, err
		}
	}
	return &AuditStore{db: db}, nil
}

func (s *AuditStore) Write(ctx context.Context, event audit.Event) error {
	document, err := json.Marshal(event)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, s.db.Rebind(
		`INSERT INTO airlock_audit (time_ns, trace_id, tool, principal, result, plan_id, document)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`),
		event.Time.UnixNano(), event.TraceID, event.Tool, event.Principal, event.Result, event.PlanID, string(document),
	)
	return err
}

// Search returns the newest events that q matches, at most q.Limit
// (0: all), oldest first.
func (s *AuditStore) Search(ctx context.Context, q audit.Query) ([]audit.Event, error) {
	var where []string
	var args []any
	// add binds one more argument as the next $n.
	add := func(cond string, arg any) {
		args = append(args, arg)
		where = append(where, cond+" $"+strconv.Itoa(len(args)))
	}
	for column, value := range map[string]string{
		"trace_id": q.TraceID, "tool": q.Tool, "principal": q.Subject, "result": q.Outcome, "plan_id": q.PlanID,
	} {
		if value != "" {
			add(column+" =", value)
		}
	}
	if !q.Since.IsZero() {
		add("time_ns >=", q.Since.UnixNano())
	}
	if !q.Until.IsZero() {
		add("time_ns <", q.Until.UnixNano())
	}
	query := "SELECT document FROM airlock_audit"
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY time_ns DESC"
	if q.Limit > 0 {
		query += " LIMIT " + strconv.Itoa(q.Limit)
	}
	rows, err := s.db.QueryContext(ctx, s.db.Rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []audit.Event
	for rows.Next() {
		var document string
		if err := rows.Scan(&document); err != nil {
			return nil, err
		}
		var event audit.Event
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

// Prune deletes events older than before and reports how many went.
func (s *AuditStore) Prune(ctx context.Context, before time.Time) (int64, error) {
	result, err := s.db.ExecContext(ctx, s.db.Rebind(`DELETE FROM airlock_audit WHERE time_ns < $1`), before.UnixNano())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
