package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

// Migrate brings db to the newest schema.
func Migrate(ctx context.Context, db *sqldb.DB) error {
	return db.Migrate(ctx, migrations)
}

var migrations = []sqldb.Migration{
	{Version: 1, Statements: v1, Postgres: v1Postgres},
	{Version: 2, Statements: v2},
}

// v1Postgres gives airlock_audit a primary key, which PostgreSQL logical
// replication needs to publish deletes (retention). SQLite tables already
// have a rowid.
var v1Postgres = []string{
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
	`CREATE INDEX airlock_plans_state_expires ON airlock_plans (state, expires_unix)`,
	`CREATE INDEX airlock_plans_created ON airlock_plans (created_unix)`,
	`CREATE INDEX airlock_plans_owner_created ON airlock_plans (owner, created_unix)`,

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
		dlp_findings INTEGER NOT NULL DEFAULT 0,
		estimated_tokens BIGINT NOT NULL DEFAULT 0,
		downstream_ms BIGINT NOT NULL DEFAULT 0,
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
	`CREATE INDEX airlock_api_tokens_created ON airlock_api_tokens (created_unix)`,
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

	`CREATE TABLE airlock_discovery (upstream TEXT PRIMARY KEY, issued BIGINT NOT NULL, committed BIGINT NOT NULL)`,
	// Monotonic revision counters (replicas compare them instead of clocks).
	`CREATE TABLE airlock_revisions (name TEXT PRIMARY KEY, revision BIGINT NOT NULL)`,
	`INSERT INTO airlock_revisions (name, revision) VALUES ('catalog', 1)`,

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
	`CREATE INDEX airlock_oauth_families_expires ON airlock_oauth_families (expires_unix)`,
	`CREATE TABLE airlock_oauth_refresh (
		hash TEXT PRIMARY KEY,
		family TEXT NOT NULL,
		used_unix BIGINT NOT NULL,
		expires_unix BIGINT NOT NULL
	)`,
	`CREATE INDEX airlock_oauth_refresh_family ON airlock_oauth_refresh (family)`,
	`CREATE INDEX airlock_oauth_refresh_expires ON airlock_oauth_refresh (expires_unix)`,

	`CREATE TABLE airlock_upstreams (
		name TEXT PRIMARY KEY,
		enabled BIGINT NOT NULL,
		version BIGINT NOT NULL,
		image_digest TEXT NOT NULL DEFAULT '',
		upstream_json TEXT NOT NULL,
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
		updated_by TEXT NOT NULL,
		updated_unix BIGINT NOT NULL,
		PRIMARY KEY (name, version)
	)`,
	`INSERT INTO airlock_revisions (name, revision) VALUES ('upstreams', 1)`,

	`CREATE TABLE airlock_settings (
		key TEXT PRIMARY KEY,
		value_json TEXT NOT NULL,
		version BIGINT NOT NULL,
		updated_by TEXT NOT NULL,
		updated_unix BIGINT NOT NULL
	)`,
	`CREATE TABLE airlock_assets (
		name TEXT PRIMARY KEY,
		owner_team TEXT NOT NULL DEFAULT '',
		criticality TEXT NOT NULL DEFAULT '',
		labels_json TEXT NOT NULL DEFAULT '{}',
		version BIGINT NOT NULL DEFAULT 1,
		updated_by TEXT NOT NULL,
		updated_unix BIGINT NOT NULL
	)`,
	`CREATE TABLE airlock_llm_routes (
		name TEXT PRIMARY KEY,
		route_json TEXT NOT NULL,
		version BIGINT NOT NULL DEFAULT 1,
		updated_by TEXT NOT NULL,
		updated_unix BIGINT NOT NULL
	)`,
	`CREATE TABLE airlock_a2a_agents (
		name TEXT PRIMARY KEY,
		agent_json TEXT NOT NULL,
		version BIGINT NOT NULL DEFAULT 1,
		updated_by TEXT NOT NULL,
		updated_unix BIGINT NOT NULL
	)`,
	`CREATE TABLE airlock_composites (
		name TEXT PRIMARY KEY,
		composite_json TEXT NOT NULL,
		version BIGINT NOT NULL DEFAULT 1,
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

	`CREATE TABLE airlock_roles (
		name TEXT PRIMARY KEY,
		description TEXT NOT NULL,
		enabled BIGINT NOT NULL,
		permissions_json TEXT NOT NULL,
		version BIGINT NOT NULL,
		created_by TEXT NOT NULL,
		updated_by TEXT NOT NULL,
		created_unix BIGINT NOT NULL,
		updated_unix BIGINT NOT NULL
	)`,
	`INSERT INTO airlock_revisions (name, revision) VALUES ('roles', 1)`,

	`CREATE TABLE airlock_change_intents (
		id TEXT PRIMARY KEY,
		domain TEXT NOT NULL DEFAULT 'iam',
		action TEXT NOT NULL,
		target TEXT NOT NULL,
		actor TEXT NOT NULL,
		payload_hash TEXT NOT NULL,
		summary TEXT NOT NULL,
		expires_unix BIGINT NOT NULL,
		consumed_unix BIGINT NOT NULL DEFAULT 0,
		created_unix BIGINT NOT NULL
	)`,
	`CREATE INDEX airlock_change_intents_expires ON airlock_change_intents (expires_unix)`,

	`CREATE TABLE airlock_tools (
		upstream TEXT NOT NULL,
		downstream TEXT NOT NULL,
		exposed_name TEXT NOT NULL UNIQUE,
		state TEXT NOT NULL CHECK (state IN ('discovered', 'active', 'disabled', 'rejected', 'drifted')),
		approved_sha256 TEXT NOT NULL DEFAULT '',
		approved_descriptor TEXT NOT NULL DEFAULT '',
		pending_sha256 TEXT NOT NULL DEFAULT '',
		pending_descriptor TEXT NOT NULL DEFAULT '',
		injection_signals TEXT NOT NULL DEFAULT '[]',
		approved_by TEXT NOT NULL DEFAULT '',
		approved_unix BIGINT NOT NULL DEFAULT 0,
		discovered_unix BIGINT NOT NULL,
		spec_sealed TEXT NOT NULL DEFAULT '',
		version BIGINT NOT NULL DEFAULT 1,
		updated_by TEXT NOT NULL DEFAULT '',
		updated_unix BIGINT NOT NULL,
		PRIMARY KEY (upstream, downstream)
	)`,
	`CREATE INDEX airlock_tools_state ON airlock_tools (state, upstream)`,
	`CREATE TABLE airlock_tool_variants (
		name TEXT PRIMARY KEY,
		upstream TEXT NOT NULL,
		downstream TEXT NOT NULL,
		enabled BIGINT NOT NULL DEFAULT 1,
		spec_sealed TEXT NOT NULL,
		version BIGINT NOT NULL DEFAULT 1,
		updated_by TEXT NOT NULL,
		updated_unix BIGINT NOT NULL,
		FOREIGN KEY (upstream, downstream) REFERENCES airlock_tools (upstream, downstream) ON DELETE CASCADE
	)`,
	`CREATE TABLE airlock_resources (
		name TEXT PRIMARY KEY,
		upstream TEXT NOT NULL,
		enabled BIGINT NOT NULL DEFAULT 1,
		spec_sealed TEXT NOT NULL,
		version BIGINT NOT NULL DEFAULT 1,
		updated_by TEXT NOT NULL,
		updated_unix BIGINT NOT NULL
	)`,
	`CREATE TABLE airlock_prompts (
		name TEXT PRIMARY KEY,
		upstream TEXT NOT NULL,
		enabled BIGINT NOT NULL DEFAULT 1,
		spec_sealed TEXT NOT NULL,
		version BIGINT NOT NULL DEFAULT 1,
		updated_by TEXT NOT NULL,
		updated_unix BIGINT NOT NULL
	)`,
	`CREATE TABLE airlock_meta (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL,
		updated_unix BIGINT NOT NULL
	)`,
}

// v2 renames the capabilities revision row to catalog on existing databases.
var v2 = []string{
	`UPDATE airlock_revisions SET name = 'catalog' WHERE name = 'capabilities' AND NOT EXISTS (SELECT 1 FROM airlock_revisions WHERE name = 'catalog')`,
	`INSERT INTO airlock_revisions (name, revision) VALUES ('catalog', 1) ON CONFLICT (name) DO NOTHING`,
	`DELETE FROM airlock_revisions WHERE name = 'capabilities'`,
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

// BumpRevisionReturningTx increments the monotonic revision counter for name
// inside tx and returns the new revision value.
func BumpRevisionReturningTx(ctx context.Context, tx *sql.Tx, db *sqldb.DB, name string) (int64, error) {
	var rev int64
	err := tx.QueryRowContext(ctx, db.Rebind(`UPDATE airlock_revisions SET revision = revision + 1 WHERE name = $1 RETURNING revision`), name).Scan(&rev)
	return rev, err
}

const storeTimeout = 5 * time.Second
