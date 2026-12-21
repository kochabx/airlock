package iam

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

type Role struct {
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	Enabled     bool             `json:"enabled"`
	Permissions []RolePermission `json:"permissions"`
	Source      string           `json:"source,omitempty"`
	Version     int64            `json:"version,omitempty"`
	CreatedBy   string           `json:"createdBy,omitempty"`
	UpdatedBy   string           `json:"updatedBy,omitempty"`
	Created     time.Time        `json:"created,omitzero"`
	Updated     time.Time        `json:"updated,omitzero"`
}

type RolePermission struct {
	Kind      string   `json:"kind"`
	Upstreams []string `json:"upstreams,omitempty"`
	Access    []string `json:"access,omitempty"`
	Match     []string `json:"match"`
	Exclude   []string `json:"exclude,omitempty"`
}

var (
	roleName        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	ErrRoleInvalid  = errors.New("invalid role")
	ErrRoleConflict = errors.New("role already exists, is static, or its version has changed")
	ErrRoleNotFound = errors.New("role not found")
)

type RoleReferenced struct{ Accounts []string }

func (e *RoleReferenced) Error() string { return "role is assigned to accounts" }

func ValidRoleName(name string) bool { return roleName.MatchString(name) && !IsSystemRole(name) }

func ValidateRolePermissions(permissions []RolePermission) error {
	for i, p := range permissions {
		switch permissionKind(p.Kind) {
		case broker.KindTool, broker.KindResource, broker.KindPrompt, broker.KindLLM, broker.KindA2ATask:
		default:
			return fmt.Errorf("%w: permission %d has unknown kind %q", ErrRoleInvalid, i+1, p.Kind)
		}
		if len(p.Match) == 0 {
			return fmt.Errorf("%w: permission %d needs a match pattern", ErrRoleInvalid, i+1)
		}
		for _, patterns := range [][]string{p.Match, p.Exclude, p.Upstreams} {
			for _, pattern := range patterns {
				if _, err := path.Match(pattern, ""); pattern == "" || err != nil {
					return fmt.Errorf("%w: permission %d has invalid pattern %q", ErrRoleInvalid, i+1, pattern)
				}
			}
		}
		for _, value := range p.Access {
			switch broker.AccessLevel(value) {
			case broker.AccessRead:
			case broker.AccessWrite, broker.AccessDestructive:
				if p.Kind == broker.KindTool || permissionKind(p.Kind) == broker.KindA2ATask {
					continue
				}
				fallthrough
			default:
				return fmt.Errorf("%w: permission %d has invalid access %q for %s", ErrRoleInvalid, i+1, value, p.Kind)
			}
		}
	}
	return nil
}

func (p RolePermission) Allows(kind, upstream string, access broker.AccessLevel, names ...string) bool {
	return permissionKind(p.Kind) == permissionKind(kind) &&
		(len(p.Upstreams) == 0 || matchesRolePattern(p.Upstreams, upstream)) &&
		(len(p.Access) == 0 || slices.Contains(p.Access, string(access))) &&
		matchesRolePattern(p.Match, names...) && !matchesRolePattern(p.Exclude, names...)
}

func matchesRolePattern(patterns []string, names ...string) bool {
	for _, pattern := range patterns {
		for _, name := range names {
			if matched, _ := path.Match(pattern, name); matched {
				return true
			}
		}
	}
	return false
}

// RoleMatch describes a capability and the backends covered by its permission.
type RoleMatch struct {
	Name     string             `json:"name"`
	Upstream string             `json:"upstream"`
	Access   broker.AccessLevel `json:"access"`
}

type RolePreview struct {
	Matched map[string][]RoleMatch `json:"matched"`
	Counts  map[string]int         `json:"counts"`
}

type RoleView struct {
	Role
	Shadowed      bool `json:"shadowed,omitempty"`
	BoundAccounts int  `json:"boundAccounts"`
	RolePreview
}

// RoleStore persists dynamic business roles.
type RoleStore interface {
	Revision(ctx context.Context) (string, error)
	List(ctx context.Context) ([]Role, error)
	Get(ctx context.Context, name string) (Role, error)
	Create(ctx context.Context, role Role, actor string) (Role, error)
	Update(ctx context.Context, role Role, actor string) (Role, error)
	Delete(ctx context.Context, name string, force bool) error
	BindingCounts(ctx context.Context) (map[string]int, error)
}

func permissionKind(kind string) string {
	if kind == "a2a" {
		return broker.KindA2ATask
	}
	return kind
}
