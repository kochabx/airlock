package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"slices"
	"time"

	controlplane "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

type RoleStore struct{ db *sqldb.DB }

var _ iam.RoleStore = (*RoleStore)(nil)

func OpenRoles(ctx context.Context, db *sqldb.DB) (*RoleStore, error) {
	if err := Migrate(ctx, db); err != nil {
		return nil, err
	}
	return &RoleStore{db: db}, nil
}

const roleTimeout = 5 * time.Second
const selectRole = `SELECT name, description, enabled, permissions_json, version,
	created_by, updated_by, created_unix, updated_unix FROM airlock_roles`

func (s *RoleStore) Revision(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, roleTimeout)
	defer cancel()
	return ReadRevision(ctx, s.db, controlplane.DomainRoles)
}

func scanRole(row interface{ Scan(...any) error }) (iam.Role, error) {
	var role iam.Role
	var enabled, created, updated int64
	var permissions string
	err := row.Scan(&role.Name, &role.Description, &enabled, &permissions, &role.Version,
		&role.CreatedBy, &role.UpdatedBy, &created, &updated)
	if err != nil {
		return role, err
	}
	role.Source = controlplane.SourceDB
	role.Enabled = enabled != 0
	role.Created, role.Updated = sqldb.FromUnixNano(created), sqldb.FromUnixNano(updated)
	err = json.Unmarshal([]byte(permissions), &role.Permissions)
	return role, err
}

func (s *RoleStore) List(ctx context.Context) ([]iam.Role, error) {
	ctx, cancel := context.WithTimeout(ctx, roleTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, selectRole+" ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []iam.Role{}
	for rows.Next() {
		role, err := scanRole(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, role)
	}
	return result, rows.Err()
}

func (s *RoleStore) Get(ctx context.Context, name string) (iam.Role, error) {
	ctx, cancel := context.WithTimeout(ctx, roleTimeout)
	defer cancel()
	role, err := scanRole(s.db.QueryRowContext(ctx, s.db.Rebind(selectRole+" WHERE name = $1"), name))
	if errors.Is(err, sql.ErrNoRows) {
		err = iam.ErrRoleNotFound
	}
	return role, err
}

func (s *RoleStore) Create(ctx context.Context, role iam.Role, actor string) (iam.Role, error) {
	role.Version = 0
	return s.put(ctx, role, actor)
}

func (s *RoleStore) Update(ctx context.Context, role iam.Role, actor string) (iam.Role, error) {
	if role.Version < 1 {
		return iam.Role{}, iam.ErrRoleInvalid
	}
	return s.put(ctx, role, actor)
}

func (s *RoleStore) put(ctx context.Context, role iam.Role, actor string) (iam.Role, error) {
	if !iam.ValidRoleName(role.Name) {
		return iam.Role{}, iam.ErrRoleInvalid
	}
	if err := iam.ValidateRolePermissions(role.Permissions); err != nil {
		return iam.Role{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, roleTimeout)
	defer cancel()
	data, err := json.Marshal(role.Permissions)
	if err != nil {
		return iam.Role{}, err
	}
	var record iam.Role
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		now := sqldb.UnixNano(time.Now())
		var enabled int64
		if role.Enabled {
			enabled = 1
		}
		var query string
		var args []any
		if role.Version == 0 {
			query = `INSERT INTO airlock_roles
			(name, description, enabled, permissions_json, version, created_by, updated_by, created_unix, updated_unix)
			VALUES ($1,$2,$3,$4,1,$5,$5,$6,$6) ON CONFLICT (name) DO NOTHING`
			args = []any{role.Name, role.Description, enabled, string(data), actor, now}
		} else {
			query = `UPDATE airlock_roles
			SET description=$1, enabled=$2, permissions_json=$3, version=version+1, updated_by=$4, updated_unix=$5
			WHERE name=$6 AND version=$7`
			args = []any{role.Description, enabled, string(data), actor, now, role.Name, role.Version}
		}
		if err := s.db.ExecCAS(ctx, tx, query, iam.ErrRoleConflict, args...); err != nil {
			return err
		}
		record, err = scanRole(tx.QueryRowContext(ctx, s.db.Rebind(selectRole+" WHERE name = $1"), role.Name))
		if err != nil {
			return err
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainRoles)
	})
	return record, err
}

func (s *RoleStore) Delete(ctx context.Context, name string, force bool) error {
	ctx, cancel := context.WithTimeout(ctx, roleTimeout)
	defer cancel()
	return s.db.WithTx(ctx, func(tx *sql.Tx) error {
		if err := s.db.ExecCAS(ctx, tx, "DELETE FROM airlock_roles WHERE name=$1", iam.ErrRoleNotFound, name); err != nil {
			return err
		}
		if !force {
			refs, err := references(ctx, tx, name)
			if err != nil {
				return err
			}
			if len(refs) > 0 {
				return &iam.RoleReferenced{Accounts: refs}
			}
		}
		return BumpRevisionTx(ctx, tx, s.db, controlplane.DomainRoles)
	})
}

func (s *RoleStore) BindingCounts(ctx context.Context) (map[string]int, error) {
	ctx, cancel := context.WithTimeout(ctx, roleTimeout)
	defer cancel()
	counts := map[string]int{}
	err := eachProfile(ctx, s.db, func(_ string, profile iam.AccountProfile) {
		seen := map[string]bool{}
		for _, name := range profile.Roles {
			if !seen[name] {
				counts[name]++
				seen[name] = true
			}
		}
	})
	return counts, err
}

func references(ctx context.Context, tx *sql.Tx, name string) ([]string, error) {
	var refs []string
	err := eachProfile(ctx, tx, func(username string, profile iam.AccountProfile) {
		if slices.Contains(profile.Roles, name) {
			refs = append(refs, username)
		}
	})
	return refs, err
}

func eachProfile(ctx context.Context, db sqldb.Queryer, visit func(string, iam.AccountProfile)) error {
	rows, err := db.QueryContext(ctx, "SELECT username, profile FROM airlock_users WHERE deleted=0 ORDER BY username")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var username, raw string
		if err := rows.Scan(&username, &raw); err != nil {
			return err
		}
		var profile iam.AccountProfile
		if err := json.Unmarshal([]byte(raw), &profile); err != nil {
			return err
		}
		visit(username, profile)
	}
	return rows.Err()
}
