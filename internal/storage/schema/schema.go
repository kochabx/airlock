// Package schema is the versioned layout of the shared database. Every
// durable store calls Migrate before use; migrations are applied once, in
// order, under a lock, so replicas starting together agree.
package schema

import (
	"context"
	"database/sql"
	"errors"
	"strconv"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

// Migrate brings db to the newest schema.
func Migrate(ctx context.Context, db *sqldb.DB) error {
	return db.Migrate(ctx, migrations)
}

var migrations = []sqldb.Migration{
	{Version: 1, Statements: v1},
	{Version: 2, Statements: v2, Postgres: v2Postgres},
	{Version: 3, Statements: v3},
	{Version: 4, Statements: v4},
	{Version: 5, Statements: v5},
	{Version: 6, Statements: v6},
}

// v2 adds the indexes expiry sweeps and plan listings filter on.
var v2 = []string{
	`CREATE INDEX airlock_oauth_families_expires ON airlock_oauth_families (expires_unix)`,
	`CREATE INDEX airlock_oauth_refresh_expires ON airlock_oauth_refresh (expires_unix)`,
	`CREATE INDEX airlock_plans_state_expires ON airlock_plans (state, expires_unix)`,
}

// v2Postgres gives airlock_audit a primary key, which PostgreSQL logical
// replication needs to publish deletes (retention). SQLite tables already
// have a rowid.
var v2Postgres = []string{
	`ALTER TABLE airlock_audit ADD COLUMN id BIGSERIAL PRIMARY KEY`,
}

// v1 is the first schema.
var v1 = []string{
	// Plans: one row per plan. The document holds the plan (sealed when an
	// encryption key is set); version is the compare-and-swap counter for
	// state transitions. The Lark card ID is its own column so updating a
	// card never races a claim.
	`CREATE TABLE airlock_plans (
		id TEXT PRIMARY KEY,
		state TEXT NOT NULL,
		owner TEXT NOT NULL,
		expires_unix BIGINT NOT NULL,
		created_unix BIGINT NOT NULL,
		version BIGINT NOT NULL,
		lark_message_id TEXT NOT NULL DEFAULT '',
		document TEXT NOT NULL
	)`,
	`CREATE INDEX airlock_plans_expires ON airlock_plans (expires_unix)`,
	`CREATE INDEX airlock_plans_state_owner ON airlock_plans (state, owner, created_unix)`,
	`CREATE INDEX airlock_plans_created ON airlock_plans (created_unix)`,

	`CREATE TABLE airlock_grants (
		id TEXT PRIMARY KEY,
		subject TEXT NOT NULL,
		expires_unix BIGINT NOT NULL,
		created_unix BIGINT NOT NULL,
		version BIGINT NOT NULL,
		document TEXT NOT NULL
	)`,
	`CREATE INDEX airlock_grants_subject ON airlock_grants (subject, created_unix)`,
	`CREATE INDEX airlock_grants_expires ON airlock_grants (expires_unix)`,

	`CREATE TABLE airlock_audit (
		time_ns BIGINT NOT NULL,
		trace_id TEXT NOT NULL,
		tool TEXT NOT NULL,
		principal TEXT NOT NULL,
		result TEXT NOT NULL,
		plan_id TEXT NOT NULL,
		document TEXT NOT NULL
	)`,
	`CREATE INDEX airlock_audit_time ON airlock_audit (time_ns)`,
	`CREATE INDEX airlock_audit_trace ON airlock_audit (trace_id)`,
	`CREATE INDEX airlock_audit_principal ON airlock_audit (principal, time_ns)`,
	`CREATE INDEX airlock_audit_tool ON airlock_audit (tool, time_ns)`,
	`CREATE INDEX airlock_audit_result ON airlock_audit (result, time_ns)`,
	`CREATE INDEX airlock_audit_plan ON airlock_audit (plan_id)`,

	`CREATE TABLE airlock_users (
		username TEXT PRIMARY KEY,
		source TEXT NOT NULL,
		kind TEXT NOT NULL CHECK (kind IN ('user', 'service')),
		password_hash TEXT NOT NULL,
		totp_secret TEXT NOT NULL,
		profile TEXT NOT NULL,
		lark_open_id TEXT NOT NULL,
		disabled BIGINT NOT NULL,
		deleted BIGINT NOT NULL DEFAULT 0,
		must_change BIGINT NOT NULL,
		generation BIGINT NOT NULL,
		created_unix BIGINT NOT NULL,
		updated_unix BIGINT NOT NULL
	)`,
	`CREATE UNIQUE INDEX airlock_users_lark ON airlock_users (lark_open_id) WHERE lark_open_id <> ''`,
	`CREATE TABLE airlock_api_tokens (
		id TEXT PRIMARY KEY,
		owner TEXT NOT NULL,
		name TEXT NOT NULL,
		hash TEXT NOT NULL UNIQUE,
		expires_unix BIGINT NOT NULL,
		last_used_unix BIGINT NOT NULL,
		revoked_unix BIGINT NOT NULL,
		created_unix BIGINT NOT NULL
	)`,
	`CREATE INDEX airlock_api_tokens_owner ON airlock_api_tokens (owner, created_unix)`,
	// First-run setup: row 1 records the administrator once created (its
	// primary key makes setup succeed once across racing replicas); the
	// pending one-time setup token is shared by replicas as a hash.
	`CREATE TABLE airlock_setup (
		id BIGINT PRIMARY KEY,
		username TEXT NOT NULL,
		done_unix BIGINT NOT NULL
	)`,
	`CREATE TABLE airlock_setup_tokens (
		id BIGINT PRIMARY KEY,
		token_hash TEXT NOT NULL,
		expires_unix BIGINT NOT NULL
	)`,

	`CREATE TABLE airlock_tool_reviews (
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
	`CREATE INDEX airlock_tool_reviews_state ON airlock_tool_reviews (state, upstream, tool)`,
	`CREATE TABLE airlock_discovery (upstream TEXT PRIMARY KEY, issued BIGINT NOT NULL, committed BIGINT NOT NULL)`,
	`CREATE TABLE airlock_current_tools (upstream TEXT NOT NULL, tool TEXT NOT NULL, sha256 TEXT NOT NULL, PRIMARY KEY (upstream, tool))`,
	// Monotonic revision counters (replicas compare them instead of clocks).
	`CREATE TABLE airlock_revisions (name TEXT PRIMARY KEY, revision BIGINT NOT NULL)`,
	`INSERT INTO airlock_revisions (name, revision) VALUES ('tool_reviews', 1)`,

	// OAuth 2.1 authorization server: public clients (registered or cached
	// Client ID Metadata Documents), single-use codes and refresh token
	// families. Codes and refresh tokens are stored as SHA-256 hashes.
	`CREATE TABLE airlock_oauth_clients (
		id TEXT PRIMARY KEY,
		kind TEXT NOT NULL CHECK (kind IN ('dcr', 'cimd')),
		name TEXT NOT NULL,
		redirect_uris TEXT NOT NULL,
		created_unix BIGINT NOT NULL,
		last_used_unix BIGINT NOT NULL,
		fetched_unix BIGINT NOT NULL
	)`,
	`CREATE TABLE airlock_oauth_codes (
		hash TEXT PRIMARY KEY,
		expires_unix BIGINT NOT NULL,
		document TEXT NOT NULL
	)`,
	`CREATE INDEX airlock_oauth_codes_expires ON airlock_oauth_codes (expires_unix)`,
	`CREATE TABLE airlock_oauth_families (
		id TEXT PRIMARY KEY,
		client_id TEXT NOT NULL,
		subject TEXT NOT NULL,
		resource TEXT NOT NULL,
		scope TEXT NOT NULL,
		generation BIGINT NOT NULL,
		created_unix BIGINT NOT NULL,
		last_used_unix BIGINT NOT NULL,
		expires_unix BIGINT NOT NULL,
		revoked_unix BIGINT NOT NULL
	)`,
	`CREATE INDEX airlock_oauth_families_subject ON airlock_oauth_families (subject, created_unix)`,
	`CREATE INDEX airlock_oauth_families_client ON airlock_oauth_families (client_id)`,
	`CREATE TABLE airlock_oauth_refresh (
		hash TEXT PRIMARY KEY,
		family TEXT NOT NULL,
		used_unix BIGINT NOT NULL,
		expires_unix BIGINT NOT NULL
	)`,
	`CREATE INDEX airlock_oauth_refresh_family ON airlock_oauth_refresh (family)`,
}

var v3 = []string{
	`CREATE TABLE airlock_upstreams (
    name TEXT PRIMARY KEY,
    enabled BIGINT NOT NULL,
    version BIGINT NOT NULL,
    image_digest TEXT NOT NULL DEFAULT '',
    upstream_json TEXT NOT NULL,
    rules_json TEXT NOT NULL,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_unix BIGINT NOT NULL,
    updated_unix BIGINT NOT NULL
)`,
	`CREATE TABLE airlock_upstream_secrets (
    name TEXT PRIMARY KEY,
    ciphertext TEXT NOT NULL,
    secret_keys TEXT NOT NULL DEFAULT '[]',
    version BIGINT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_unix BIGINT NOT NULL
)`,
	`CREATE TABLE airlock_upstream_history (
    name TEXT NOT NULL,
    version BIGINT NOT NULL,
    image_digest TEXT NOT NULL DEFAULT '',
    upstream_json TEXT NOT NULL,
    rules_json TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_unix BIGINT NOT NULL,
    PRIMARY KEY (name, version)
)`,
	`INSERT INTO airlock_revisions (name, revision) VALUES ('upstreams', 1)`,
}

var v4 = []string{
	`CREATE TABLE airlock_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    version BIGINT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_unix BIGINT NOT NULL
)`,
	`CREATE TABLE airlock_assets (
    name TEXT PRIMARY KEY,
    environment TEXT NOT NULL,
    owner_team TEXT NOT NULL DEFAULT '',
    criticality TEXT NOT NULL DEFAULT '',
    labels_json TEXT NOT NULL DEFAULT '{}',
    updated_by TEXT NOT NULL,
    updated_unix BIGINT NOT NULL
)`,
	`CREATE TABLE airlock_llm_routes (
    name TEXT PRIMARY KEY,
    route_json TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_unix BIGINT NOT NULL
)`,
	`CREATE TABLE airlock_a2a_agents (
    name TEXT PRIMARY KEY,
    agent_json TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_unix BIGINT NOT NULL
)`,
	`CREATE TABLE airlock_composites (
    name TEXT PRIMARY KEY,
    composite_json TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_unix BIGINT NOT NULL
)`,
	`CREATE TABLE airlock_custom_policies (
    name TEXT PRIMARY KEY,
    rego TEXT NOT NULL,
    test_rego TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT 'enforce',
    enabled BIGINT NOT NULL,
    version BIGINT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_unix BIGINT NOT NULL
)`,
	`INSERT INTO airlock_revisions (name, revision) VALUES ('governance', 1)`,
}

// Existing records retain their versions. All subsequent writes use the
// governance revision as the row version so a deleted version is never reused.
var v5 = []string{
	`ALTER TABLE airlock_assets ADD COLUMN version BIGINT NOT NULL DEFAULT 1`,
	`ALTER TABLE airlock_llm_routes ADD COLUMN version BIGINT NOT NULL DEFAULT 1`,
	`ALTER TABLE airlock_a2a_agents ADD COLUMN version BIGINT NOT NULL DEFAULT 1`,
	`ALTER TABLE airlock_composites ADD COLUMN version BIGINT NOT NULL DEFAULT 1`,
}

// Prune existing upstream configuration history to at most 3 newest versions per upstream.
var v6 = []string{
	`DELETE FROM airlock_upstream_history
	WHERE version NOT IN (
		SELECT h2.version
		FROM airlock_upstream_history h2
		WHERE h2.name = airlock_upstream_history.name
		ORDER BY h2.version DESC
		LIMIT 3
	)`,
}

// ReadRevision returns the monotonic revision counter for a named module.
func ReadRevision(ctx context.Context, db *sqldb.DB, name string) (string, error) {
	var rev int64
	err := db.QueryRowContext(ctx, db.Rebind(`SELECT revision FROM airlock_revisions WHERE name = $1`), name).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		return "0", nil
	}
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(rev, 10), nil
}

// BumpRevisionTx increments the monotonic revision counter for name inside tx.
func BumpRevisionTx(ctx context.Context, tx *sql.Tx, db *sqldb.DB, name string) error {
	_, err := tx.ExecContext(ctx, db.Rebind(`UPDATE airlock_revisions SET revision = revision + 1 WHERE name = $1`), name)
	return err
}
