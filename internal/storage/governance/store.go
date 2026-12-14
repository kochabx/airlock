package governance

import (
	"context"
	"database/sql"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/storage/schema"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

const queryTimeout = 10 * time.Second

// Store persists dynamic governance settings, assets, templates, routes,
// agents, composites, and custom OPA policies.
type Store struct {
	db  *sqldb.DB
	Now func() time.Time
}

// Open migrates the database and returns a governance store.
func Open(ctx context.Context, db *sqldb.DB) (*Store, error) {
	if err := schema.Migrate(ctx, db); err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Revision returns the monotonic governance revision counter.
func (s *Store) Revision(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	return schema.ReadRevision(ctx, s.db, "governance")
}

// Resource identifies a versioned governance table.
type Resource string

const (
	Settings   Resource = "airlock_settings"
	Assets     Resource = "airlock_assets"
	LLMRoutes  Resource = "airlock_llm_routes"
	A2AAgents  Resource = "airlock_a2a_agents"
	Composites Resource = "airlock_composites"
	Policies   Resource = "airlock_custom_policies"
)

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *Store) version(ctx context.Context, db rowQuerier, resource Resource, name string) (int64, error) {
	var idCol string
	switch resource {
	case Settings:
		idCol = "key"
	case Assets, LLMRoutes, A2AAgents, Composites, Policies:
		idCol = "name"
	default:
		return 0, fmt.Errorf("unknown governance resource %q", resource)
	}
	//nolint:gosec // G201: table and column names come from the allowlist above
	query := fmt.Sprintf("SELECT version FROM %s WHERE %s = $1", resource, idCol)
	var version int64
	err := db.QueryRowContext(ctx, s.db.Rebind(query), name).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return version, err
}

// Version reads the version to supply to a subsequent mutation. Zero denotes
// an absent record and is only a valid precondition for creation.
func (s *Store) Version(ctx context.Context, resource Resource, name string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	return s.version(ctx, s.db, resource, name)
}

// mutate advances and locks the revision row before comparing the record's
// version. PostgreSQL serializes writers on that row; SQLite starts a write
// transaction here before any reads. Both changes roll back on a conflict.
func (s *Store) mutate(ctx context.Context, resource Resource, name string, expected int64, deleting bool, write func(context.Context, *sql.Tx, int64) error) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var next int64
	if err := tx.QueryRowContext(ctx, `
		UPDATE airlock_revisions SET revision = revision + 1
		WHERE name = 'governance' RETURNING revision`).Scan(&next); err != nil {
		return 0, err
	}
	current, err := s.version(ctx, tx, resource, name)
	if err != nil {
		return 0, err
	}
	if current != expected {
		return 0, broker.ErrGovernanceConflict
	}
	if deleting && current == 0 {
		return 0, broker.ErrGovernanceNotFound
	}
	if err := write(ctx, tx, next); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return next, nil
}

// GetSetting returns a singleton governance setting by key.
func (s *Store) GetSetting(ctx context.Context, key string) (broker.GovernanceSetting, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var (
		val     string
		version int64
		by      string
		ts      int64
	)
	err := s.db.QueryRowContext(ctx, s.db.Rebind(`
		SELECT value_json, version, updated_by, updated_unix
		FROM airlock_settings WHERE key = $1`), key).Scan(&val, &version, &by, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return broker.GovernanceSetting{}, broker.ErrGovernanceNotFound
	}
	if err != nil {
		return broker.GovernanceSetting{}, err
	}
	return broker.GovernanceSetting{
		Key:       key,
		Value:     jsontext.Value(val),
		Version:   version,
		UpdatedBy: by,
		UpdatedAt: time.Unix(ts, 0).UTC(),
	}, nil
}

// PutSetting creates or updates a setting at the expected version.
func (s *Store) PutSetting(ctx context.Context, key string, value jsontext.Value, actor string, expected int64) (broker.GovernanceSetting, error) {
	now := s.now().Truncate(time.Second)
	version, err := s.mutate(ctx, Settings, key, expected, false, func(ctx context.Context, tx *sql.Tx, next int64) error {
		_, err := tx.ExecContext(ctx, s.db.Rebind(`
			INSERT INTO airlock_settings (key, value_json, version, updated_by, updated_unix)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (key) DO UPDATE SET
				value_json = excluded.value_json, version = excluded.version,
				updated_by = excluded.updated_by, updated_unix = excluded.updated_unix`),
			key, string(value), next, actor, now.Unix())
		return err
	})
	if err != nil {
		return broker.GovernanceSetting{}, err
	}
	return broker.GovernanceSetting{Key: key, Value: value, Version: version, UpdatedBy: actor, UpdatedAt: now}, nil
}

// ListAssets returns all dynamic asset inventory entries.
func (s *Store) ListAssets(ctx context.Context) ([]broker.AssetRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `
		SELECT name, environment, owner_team, criticality, labels_json, version, updated_by, updated_unix
		FROM airlock_assets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []broker.AssetRecord{}
	for rows.Next() {
		var (
			r          broker.AssetRecord
			labelsJSON string
			ts         int64
		)
		if err := rows.Scan(&r.Name, &r.Environment, &r.OwnerTeam, &r.Criticality, &labelsJSON, &r.Version, &r.UpdatedBy, &ts); err != nil {
			return nil, err
		}
		if labelsJSON != "" && labelsJSON != "{}" {
			_ = json.Unmarshal([]byte(labelsJSON), &r.Labels)
		}
		r.UpdatedAt = time.Unix(ts, 0).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// PutAsset creates or updates an asset at the expected version.
func (s *Store) PutAsset(ctx context.Context, r broker.AssetRecord, actor string, expected int64) error {
	labels := "{}"
	if len(r.Labels) > 0 {
		b, err := json.Marshal(r.Labels)
		if err != nil {
			return err
		}
		labels = string(b)
	}
	_, err := s.mutate(ctx, Assets, r.Name, expected, false, func(ctx context.Context, tx *sql.Tx, next int64) error {
		_, err := tx.ExecContext(ctx, s.db.Rebind(`
			INSERT INTO airlock_assets (name, environment, owner_team, criticality, labels_json, version, updated_by, updated_unix)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (name) DO UPDATE SET
				environment = excluded.environment, owner_team = excluded.owner_team,
				criticality = excluded.criticality, labels_json = excluded.labels_json,
				version = excluded.version, updated_by = excluded.updated_by, updated_unix = excluded.updated_unix`),
			r.Name, r.Environment, r.OwnerTeam, r.Criticality, labels, next, actor, s.now().Unix())
		return err
	})
	return err
}

func (s *Store) DeleteAsset(ctx context.Context, name string, expected int64) error {
	return s.deleteNamed(ctx, Assets, name, expected)
}

func (s *Store) listNamed(ctx context.Context, table, idCol, jsonCol string) ([]broker.NamedJSONRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	//nolint:gosec // G201: table and column names are internal constants
	q := fmt.Sprintf(`SELECT %s, %s, version, updated_by, updated_unix FROM %s ORDER BY %s`, idCol, jsonCol, table, idCol)
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []broker.NamedJSONRecord{}
	for rows.Next() {
		var (
			rec  broker.NamedJSONRecord
			spec string
			ts   int64
		)
		if err := rows.Scan(&rec.Name, &spec, &rec.Version, &rec.UpdatedBy, &ts); err != nil {
			return nil, err
		}
		rec.Spec = jsontext.Value(spec)
		rec.UpdatedAt = time.Unix(ts, 0).UTC()
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) putNamed(ctx context.Context, resource Resource, jsonCol, name string, spec jsontext.Value, actor string, expected int64) error {
	_, err := s.mutate(ctx, resource, name, expected, false, func(ctx context.Context, tx *sql.Tx, next int64) error {
		//nolint:gosec // G201: resource and JSON column are internal constants
		q := fmt.Sprintf(`
			INSERT INTO %s (name, %s, version, updated_by, updated_unix)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (name) DO UPDATE SET
				%s = excluded.%s, version = excluded.version,
				updated_by = excluded.updated_by, updated_unix = excluded.updated_unix`, resource, jsonCol, jsonCol, jsonCol)
		_, err := tx.ExecContext(ctx, s.db.Rebind(q), name, string(spec), next, actor, s.now().Unix())
		return err
	})
	return err
}

func (s *Store) deleteNamed(ctx context.Context, resource Resource, name string, expected int64) error {
	_, err := s.mutate(ctx, resource, name, expected, true, func(ctx context.Context, tx *sql.Tx, _ int64) error {
		//nolint:gosec // G201: resource is an internal constant
		q := fmt.Sprintf("DELETE FROM %s WHERE name = $1", resource)
		_, err := tx.ExecContext(ctx, s.db.Rebind(q), name)
		return err
	})
	return err
}

func (s *Store) ListLLMRoutes(ctx context.Context) ([]broker.NamedJSONRecord, error) {
	return s.listNamed(ctx, "airlock_llm_routes", "name", "route_json")
}
func (s *Store) PutLLMRoute(ctx context.Context, name string, spec jsontext.Value, actor string, expected int64) error {
	return s.putNamed(ctx, LLMRoutes, "route_json", name, spec, actor, expected)
}
func (s *Store) DeleteLLMRoute(ctx context.Context, name string, expected int64) error {
	return s.deleteNamed(ctx, LLMRoutes, name, expected)
}

func (s *Store) ListA2AAgents(ctx context.Context) ([]broker.NamedJSONRecord, error) {
	return s.listNamed(ctx, "airlock_a2a_agents", "name", "agent_json")
}
func (s *Store) PutA2AAgent(ctx context.Context, name string, spec jsontext.Value, actor string, expected int64) error {
	return s.putNamed(ctx, A2AAgents, "agent_json", name, spec, actor, expected)
}
func (s *Store) DeleteA2AAgent(ctx context.Context, name string, expected int64) error {
	return s.deleteNamed(ctx, A2AAgents, name, expected)
}

func (s *Store) ListComposites(ctx context.Context) ([]broker.NamedJSONRecord, error) {
	return s.listNamed(ctx, "airlock_composites", "name", "composite_json")
}
func (s *Store) PutComposite(ctx context.Context, name string, spec jsontext.Value, actor string, expected int64) error {
	return s.putNamed(ctx, Composites, "composite_json", name, spec, actor, expected)
}
func (s *Store) DeleteComposite(ctx context.Context, name string, expected int64) error {
	return s.deleteNamed(ctx, Composites, name, expected)
}

// ListPolicies returns all custom OPA policy records.
func (s *Store) ListPolicies(ctx context.Context) ([]broker.CustomPolicyRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `
		SELECT name, rego, test_rego, mode, enabled, version, updated_by, updated_unix
		FROM airlock_custom_policies ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []broker.CustomPolicyRecord{}
	for rows.Next() {
		var (
			p       broker.CustomPolicyRecord
			enabled int64
			ts      int64
		)
		if err := rows.Scan(&p.Name, &p.Rego, &p.TestRego, &p.Mode, &enabled, &p.Version, &p.UpdatedBy, &ts); err != nil {
			return nil, err
		}
		p.Enabled = enabled != 0
		p.UpdatedAt = time.Unix(ts, 0).UTC()
		out = append(out, p)
	}
	return out, rows.Err()
}

// PutPolicy creates or updates a custom policy at p.Version.
func (s *Store) PutPolicy(ctx context.Context, p broker.CustomPolicyRecord, actor string) (broker.CustomPolicyRecord, error) {
	enabled := int64(0)
	if p.Enabled {
		enabled = 1
	}
	if p.Mode == "" {
		p.Mode = "enforce"
	}
	p.UpdatedAt = s.now().Truncate(time.Second)
	p.UpdatedBy = actor
	version, err := s.mutate(ctx, Policies, p.Name, p.Version, false, func(ctx context.Context, tx *sql.Tx, next int64) error {
		_, err := tx.ExecContext(ctx, s.db.Rebind(`
			INSERT INTO airlock_custom_policies (name, rego, test_rego, mode, enabled, version, updated_by, updated_unix)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (name) DO UPDATE SET
				rego = excluded.rego, test_rego = excluded.test_rego, mode = excluded.mode,
				enabled = excluded.enabled, version = excluded.version,
				updated_by = excluded.updated_by, updated_unix = excluded.updated_unix`),
			p.Name, p.Rego, p.TestRego, p.Mode, enabled, next, actor, p.UpdatedAt.Unix())
		return err
	})
	if err != nil {
		return broker.CustomPolicyRecord{}, err
	}
	p.Version = version
	return p, nil
}

func (s *Store) DeletePolicy(ctx context.Context, name string, expected int64) error {
	return s.deleteNamed(ctx, Policies, name, expected)
}
