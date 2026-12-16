package roles

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"slices"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/storage/schema"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

type Store struct{ db *sqldb.DB }

func Open(ctx context.Context, db *sqldb.DB) (*Store, error) {
	if err := schema.Migrate(ctx, db); err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

const timeout = 5 * time.Second
const selectRole = `SELECT name, description, enabled, permissions_json, version,
	created_by, updated_by, created_unix, updated_unix FROM airlock_roles`

func (s *Store) Revision(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return schema.ReadRevision(ctx, s.db, "roles")
}

func scan(row interface{ Scan(...any) error }) (broker.Role, error) {
	var role broker.Role
	var enabled, created, updated int64
	var permissions string
	err := row.Scan(&role.Name, &role.Description, &enabled, &permissions, &role.Version,
		&role.CreatedBy, &role.UpdatedBy, &created, &updated)
	if err != nil {
		return role, err
	}
	role.Source = "db"
	role.Enabled = enabled != 0
	role.Created, role.Updated = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()
	err = json.Unmarshal([]byte(permissions), &role.Permissions)
	return role, err
}

func (s *Store) List(ctx context.Context) ([]broker.Role, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, selectRole+" ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []broker.Role{}
	for rows.Next() {
		role, err := scan(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, role)
	}
	return result, rows.Err()
}

func (s *Store) Get(ctx context.Context, name string) (broker.Role, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	role, err := scan(s.db.QueryRowContext(ctx, s.db.Rebind(selectRole+" WHERE name = $1"), name))
	if errors.Is(err, sql.ErrNoRows) {
		err = broker.ErrRoleNotFound
	}
	return role, err
}

func (s *Store) Create(ctx context.Context, role broker.Role, actor string) (broker.Role, error) {
	role.Version = 0
	return s.put(ctx, role, actor)
}

func (s *Store) Update(ctx context.Context, role broker.Role, actor string) (broker.Role, error) {
	if role.Version < 1 {
		return broker.Role{}, broker.ErrRoleInvalid
	}
	return s.put(ctx, role, actor)
}

func (s *Store) put(ctx context.Context, role broker.Role, actor string) (broker.Role, error) {
	if !broker.ValidRoleName(role.Name) {
		return broker.Role{}, broker.ErrRoleInvalid
	}
	if err := broker.ValidateRolePermissions(role.Permissions); err != nil {
		return broker.Role{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	data, err := json.Marshal(role.Permissions)
	if err != nil {
		return broker.Role{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return broker.Role{}, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	var enabled int64
	if role.Enabled {
		enabled = 1
	}
	var result sql.Result
	if role.Version == 0 {
		result, err = tx.ExecContext(ctx, s.db.Rebind(`INSERT INTO airlock_roles
			(name, description, enabled, permissions_json, version, created_by, updated_by, created_unix, updated_unix)
			VALUES ($1,$2,$3,$4,1,$5,$5,$6,$6) ON CONFLICT (name) DO NOTHING`),
			role.Name, role.Description, enabled, string(data), actor, now)
	} else {
		result, err = tx.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_roles
			SET description=$1, enabled=$2, permissions_json=$3, version=version+1, updated_by=$4, updated_unix=$5
			WHERE name=$6 AND version=$7`), role.Description, enabled, string(data), actor, now, role.Name, role.Version)
	}
	if err := checkResult(result, err, broker.ErrRoleConflict); err != nil {
		return broker.Role{}, err
	}
	record, err := scan(tx.QueryRowContext(ctx, s.db.Rebind(selectRole+" WHERE name = $1"), role.Name))
	if err != nil {
		return broker.Role{}, err
	}
	return record, s.commit(ctx, tx)
}

func (s *Store) Delete(ctx context.Context, name string, force bool) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, s.db.Rebind("DELETE FROM airlock_roles WHERE name=$1"), name)
	if err := checkResult(result, err, broker.ErrRoleNotFound); err != nil {
		return err
	}
	if !force {
		refs, err := references(ctx, tx, name)
		if err != nil {
			return err
		}
		if len(refs) > 0 {
			return &broker.RoleReferenced{Accounts: refs}
		}
	}
	return s.commit(ctx, tx)
}

func (s *Store) commit(ctx context.Context, tx *sql.Tx) error {
	if err := schema.BumpRevisionTx(ctx, tx, s.db, "roles"); err != nil {
		return err
	}
	return tx.Commit()
}

func checkResult(result sql.Result, err, missing error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return missing
	}
	return err
}

func (s *Store) BindingCounts(ctx context.Context) (map[string]int, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	counts := map[string]int{}
	err := eachProfile(ctx, s.db, func(_ string, profile broker.AccountProfile) {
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
	err := eachProfile(ctx, tx, func(username string, profile broker.AccountProfile) {
		if slices.Contains(profile.Roles, name) {
			refs = append(refs, username)
		}
	})
	return refs, err
}

type profileQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func eachProfile(ctx context.Context, db profileQueryer, visit func(string, broker.AccountProfile)) error {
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
		var profile broker.AccountProfile
		if err := json.Unmarshal([]byte(raw), &profile); err != nil {
			return err
		}
		visit(username, profile)
	}
	return rows.Err()
}
