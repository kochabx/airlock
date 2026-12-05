// Package sqldb is the database the durable stores share: a SQLite file on
// one node or PostgreSQL across replicas. Stores write PostgreSQL-style
// $n placeholders and pass every query through Rebind.
package sqldb

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"regexp"

	_ "github.com/jackc/pgx/v5/stdlib" // registers "pgx"
	_ "modernc.org/sqlite"             // registers "sqlite"
)

// database/sql driver names.
const (
	SQLite   = "sqlite"
	Postgres = "pgx"
)

// DB is an open database and the dialect its queries need.
type DB struct {
	*sql.DB
	driver string
}

// Open opens a database. For SQLite, dsn is a file path whose directory is
// created; ":memory:" keeps a private in-memory database (tests).
func Open(ctx context.Context, driver, dsn string) (*DB, error) {
	if driver == SQLite && dsn != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dsn), 0o700); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, err
	}
	if driver == SQLite {
		// One connection: SQLite has one writer, and ":memory:" is per
		// connection.
		db.SetMaxOpenConns(1)
		if _, err := db.ExecContext(ctx, "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000"); err != nil {
			db.Close()
			return nil, err
		}
	} else if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return &DB{DB: db, driver: driver}, nil
}

// OpenSQLite opens a SQLite file (or ":memory:").
func OpenSQLite(ctx context.Context, path string) (*DB, error) { return Open(ctx, SQLite, path) }

// Postgres reports whether this is a PostgreSQL database.
func (d *DB) Postgres() bool { return d.driver != SQLite }

// Driver is the database/sql driver name.
func (d *DB) Driver() string { return d.driver }

var placeholder = regexp.MustCompile(`\$[0-9]+`)

// Rebind turns $n placeholders into ? for SQLite. Queries bind arguments in
// placeholder order, so the numbering carries no meaning there.
func (d *DB) Rebind(query string) string {
	if d.Postgres() {
		return query
	}
	return placeholder.ReplaceAllString(query, "?")
}
