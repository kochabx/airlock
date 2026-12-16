package controlplane

import (
	"fmt"
	"maps"
	"slices"

	"github.com/kochabx/airlock/internal/broker"
)

// Role is a static business role keyed by its name in Config.Roles.
type Role struct {
	Description string           `json:"description,omitempty"`
	Enabled     bool             `json:"enabled"`
	Permissions []RolePermission `json:"permissions"`
}

type RolePermission = broker.RolePermission

func checkRoles(cfg *Config) error {
	for _, name := range slices.Sorted(maps.Keys(cfg.Roles)) {
		if !broker.ValidRoleName(name) {
			return fmt.Errorf("roles: invalid business role name %q", name)
		}
		if err := broker.ValidateRolePermissions(cfg.Roles[name].Permissions); err != nil {
			return fmt.Errorf("roles.%s: %w", name, err)
		}
	}
	for _, role := range cfg.Stdio.Roles {
		if !broker.ValidRoleName(role) {
			return fmt.Errorf("stdio.roles: invalid business role name %q", role)
		}
	}
	if cfg.OIDC != nil {
		for group, grants := range cfg.OIDC.Groups {
			for _, role := range grants.StaffRoles {
				if !broker.IsStaffRole(role) {
					return fmt.Errorf("oidc.groups.%s.staffRoles: unknown staff role %q", group, role)
				}
			}
			for _, role := range grants.Roles {
				if !broker.ValidRoleName(role) {
					return fmt.Errorf("oidc.groups.%s.roles: invalid business role name %q", group, role)
				}
			}
		}
	}
	return nil
}
