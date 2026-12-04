package audit

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Store keeps audit events in the approval database so the console can
// search them on any replica, with or without a local audit file.
type Store struct {
	db       *sql.DB
	postgres bool
}

// OpenStore creates the audit table in db. dialect is the database/sql
// driver name ("sqlite" or "pgx").
func OpenStore(ctx context.Context, db *sql.DB, dialect string) (*Store, error) {
	s := &Store{db: db, postgres: dialect != "sqlite"}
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
	return s, nil
}

// placeholders numbers the positional parameters for the dialect.
func (s *Store) placeholders(query string) string {
	if !s.postgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			b.WriteString("$");b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (s *Store) Write(ctx context.Context, event Event) error {
	document, err := json.Marshal(event)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, s.placeholders(
		`INSERT INTO airlock_audit (time_ns, trace_id, tool, principal, result, plan_id, document)
		VALUES (?, ?, ?, ?, ?, ?, ?)`),
		event.Time.UnixNano(), event.TraceID, event.Tool, event.Principal, event.Result, event.PlanID, string(document),
	)
	return err
}

// Search returns the newest events that q matches, at most q.Limit
// (0: all), oldest first.
func (s *Store) Search(ctx context.Context, q Query) ([]Event, error) {
	var where []string
	var args []any
	for column, value := range map[string]string{
		"trace_id": q.TraceID, "tool": q.Tool, "principal": q.Subject, "result": q.Outcome, "plan_id": q.PlanID,
	} {
		if value != "" {
			where, args = append(where, column+" = ?"), append(args, value)
		}
	}
	if !q.Since.IsZero() {
		where, args = append(where, "time_ns >= ?"), append(args, q.Since.UnixNano())
	}
	if !q.Until.IsZero() {
		where, args = append(where, "time_ns < ?"), append(args, q.Until.UnixNano())
	}
	query := "SELECT document FROM airlock_audit"
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY time_ns DESC"
	if q.Limit > 0 {
		query += " LIMIT " + strconv.Itoa(q.Limit)
	}
	rows, err := s.db.QueryContext(ctx, s.placeholders(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var document string
		if err := rows.Scan(&document); err != nil {
			return nil, err
		}
		var event Event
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
func (s *Store) Prune(ctx context.Context, before time.Time) (int64, error) {
	result, err := s.db.ExecContext(ctx, s.placeholders(`DELETE FROM airlock_audit WHERE time_ns < ?`), before.UnixNano())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
