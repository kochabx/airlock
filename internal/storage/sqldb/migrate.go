package sqldb

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Migration is one schema version: statements applied in one transaction.
type Migration struct {
	Version    int
	Statements []string
	// Postgres runs after Statements on PostgreSQL only.
	Postgres []string
	After    func(context.Context, *sql.Tx) error
}

// migrationLock is the PostgreSQL advisory lock key that serializes
// replicas migrating one database at once.
const migrationLock = 0x6169726c6f636b // "airlock"

// Migrate applies the migrations newer than the database's version, in
// order, all in one transaction (BEGIN IMMEDIATE on SQLite, under an
// advisory lock on PostgreSQL) and records each in
// airlock_schema_migrations. A database newer than the newest migration is
// refused: an older binary must not write a schema it does not know. It
// runs once per DB and migration set; later calls return at once.
func (d *DB) Migrate(ctx context.Context, migrations []Migration) error {
	d.migrateMu.Lock()
	defer d.migrateMu.Unlock()
	if d.migratedTo != 0 && d.migratedTo == len(migrations) {
		return nil
	}
	if err := d.migrate(ctx, migrations); err != nil {
		return err
	}
	d.migratedTo = len(migrations)
	return nil
}

func (d *DB) migrate(ctx context.Context, migrations []Migration) error {
	latest := 0
	for i, m := range migrations {
		if m.Version != i+1 {
			return fmt.Errorf("schema migration %d is out of order", m.Version)
		}
		latest = m.Version
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if d.Postgres() {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, migrationLock); err != nil {
			return fmt.Errorf("schema lock: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS airlock_schema_migrations (
		version BIGINT PRIMARY KEY,
		applied_unix BIGINT NOT NULL
	)`); err != nil {
		return fmt.Errorf("schema migrations: %w", err)
	}
	var current int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM airlock_schema_migrations`).Scan(&current); err != nil {
		return err
	}
	if current > latest {
		return fmt.Errorf("database schema v%d is newer than this gateway supports (v%d)", current, latest)
	}
	for _, m := range migrations[current:] {
		statements := m.Statements
		if d.Postgres() {
			statements = append(statements[:len(statements):len(statements)], m.Postgres...)
		}
		for _, stmt := range statements {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("schema v%d: %w", m.Version, err)
			}
		}
		if m.After != nil {
			if err := m.After(ctx, tx); err != nil {
				return fmt.Errorf("schema v%d: %w", m.Version, err)
			}
		}
		if _, err := tx.ExecContext(ctx, d.Rebind(`INSERT INTO airlock_schema_migrations (version, applied_unix) VALUES ($1, $2)`),
			m.Version, UnixNano(time.Now())); err != nil {
			return fmt.Errorf("schema v%d: %w", m.Version, err)
		}
	}
	return tx.Commit()
}

// Version reports the applied schema version (0: none).
func (d *DB) Version(ctx context.Context) (int, error) {
	var v int
	err := d.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM airlock_schema_migrations`).Scan(&v)
	return v, err
}
