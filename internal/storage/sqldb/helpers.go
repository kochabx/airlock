package sqldb

import (
	"context"
	"database/sql"
	"time"
)

// UnixNano encodes t as UTC nanoseconds since the Unix epoch.
func UnixNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

// FromUnixNano decodes a UTC nanosecond epoch timestamp.
func FromUnixNano(ns int64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns).UTC()
}

// Execer is the minimal interface satisfied by *sql.DB and *sql.Tx for writes.
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Queryer is the minimal interface satisfied by *sql.DB and *sql.Tx for reads.
type Queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// WithTx runs fn inside a database transaction, rolling back on error or panic
// and committing when fn returns nil.
func (d *DB) WithTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// ExecCAS executes a compare-and-swap statement (INSERT ... ON CONFLICT DO NOTHING
// or UPDATE/DELETE ... WHERE version = $n) and returns conflictErr when no rows
// were affected.
func (d *DB) ExecCAS(ctx context.Context, exec Execer, query string, conflictErr error, args ...any) error {
	result, err := exec.ExecContext(ctx, d.Rebind(query), args...)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return conflictErr
	}
	return nil
}

// NormalizePage clamps pagination limit and offset to safe bounds.
func NormalizePage(limit, offset, defaultLimit, maxLimit int) (int, int) {
	if limit <= 0 {
		limit = defaultLimit
	}
	if maxLimit > 0 && limit > maxLimit {
		limit = maxLimit
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// RowScanner is implemented by single rows and streaming rows.
type RowScanner interface{ Scan(...any) error }

// DeleteBatched repeatedly executes a bounded DELETE statement (with LIMIT)
// until fewer than batchSize rows are affected, or ctx is canceled.
func (d *DB) DeleteBatched(ctx context.Context, batchSize int64, batchTimeout time.Duration, query string, args ...any) (int64, error) {
	rebound := d.Rebind(query)
	var total int64
	for {
		execCtx := ctx
		var cancel context.CancelFunc
		if batchTimeout > 0 {
			execCtx, cancel = context.WithTimeout(ctx, batchTimeout)
		}
		res, err := d.ExecContext(execCtx, rebound, args...)
		if cancel != nil {
			cancel()
		}
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < batchSize || ctx.Err() != nil {
			return total, ctx.Err()
		}
	}
}
