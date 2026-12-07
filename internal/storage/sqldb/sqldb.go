// Package sqldb is the database the durable stores share: a SQLite file on
// one node or PostgreSQL across replicas. Stores write PostgreSQL-style
// $n placeholders and pass every query through Rebind.
package sqldb

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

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

// Pool sizes a PostgreSQL connection pool; zero fields take the defaults.
type Pool struct {
	MaxOpen, MaxIdle         int
	MaxLifetime, MaxIdleTime time.Duration
}

// Pool defaults for PostgreSQL: enough for a busy replica without
// exhausting a shared server, and connections recycled so failovers and
// credential rotation take effect.
const (
	defaultMaxOpen     = 25
	defaultMaxIdle     = 5
	defaultMaxLifetime = 30 * time.Minute
	defaultMaxIdleTime = 5 * time.Minute
)

// WithPassword sets the password of a PostgreSQL DSN, in URL form
// (postgres://user@host/db) or keyword form (host=... user=...), escaping
// it as that form requires.
func WithPassword(dsn, password string) (string, error) {
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return "", errors.New("not a valid postgres URL")
		}
		u.User = url.UserPassword(u.User.Username(), password)
		return u.String(), nil
	}
	quoted := strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(password)
	return strings.TrimSpace(dsn) + " password='" + quoted + "'", nil
}

// OpenPostgres opens PostgreSQL with pool settings.
func OpenPostgres(ctx context.Context, dsn string, pool Pool) (*DB, error) {
	db, err := Open(ctx, Postgres, dsn)
	if err != nil {
		return nil, err
	}
	or := func(v, def int) int {
		if v > 0 {
			return v
		}
		return def
	}
	orD := func(v, def time.Duration) time.Duration {
		if v > 0 {
			return v
		}
		return def
	}
	db.SetMaxOpenConns(or(pool.MaxOpen, defaultMaxOpen))
	db.SetMaxIdleConns(min(or(pool.MaxIdle, defaultMaxIdle), or(pool.MaxOpen, defaultMaxOpen)))
	db.SetConnMaxLifetime(orD(pool.MaxLifetime, defaultMaxLifetime))
	db.SetConnMaxIdleTime(orD(pool.MaxIdleTime, defaultMaxIdleTime))
	return db, nil
}

// OpenSQLite opens a SQLite file (or ":memory:").
func OpenSQLite(ctx context.Context, path string) (*DB, error) { return Open(ctx, SQLite, path) }

// Postgres reports whether this is a PostgreSQL database.
func (d *DB) Postgres() bool { return d.driver != SQLite }

// Driver is the database/sql driver name.
func (d *DB) Driver() string { return d.driver }

// Rebind turns $n placeholders into SQLite's numbered ?n, so a query may
// use one argument several times on either database. Quoted literals and
// identifiers are left alone.
func (d *DB) Rebind(query string) string {
	if d.Postgres() {
		return query
	}
	var b strings.Builder
	b.Grow(len(query))
	var quote byte
	for i := 0; i < len(query); i++ {
		c := query[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '$' && i+1 < len(query) && query[i+1] >= '0' && query[i+1] <= '9':
			b.WriteByte('?')
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}
