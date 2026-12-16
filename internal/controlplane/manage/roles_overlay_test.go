package manage

import (
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

func TestRoleMatchingUsesBackendAndBothNames(t *testing.T) {
	target := Target{kind: "tool", upstreams: []string{"ops", "ops-backup"}, name: "ops.pods_get", raw: "pods_get", access: broker.AccessRead}
	permission := iam.RolePermission{Kind: "tool", Upstreams: []string{"ops"}, Match: []string{"pods_*"}}
	if target.Matches([]iam.RolePermission{permission}) {
		t.Fatal("permission skipped a selectable backend")
	}
	permission.Upstreams = []string{"ops*"}
	if !target.Matches([]iam.RolePermission{permission}) {
		t.Fatal("raw name should match")
	}
	permission.Exclude = []string{"ops.pods_get"}
	if target.Matches([]iam.RolePermission{permission}) {
		t.Fatal("exposed name exclusion must override raw name match")
	}
	permission.Exclude = nil
	permission.Match = []string{"ops.pods_*"}
	if !target.Matches([]iam.RolePermission{permission}) {
		t.Fatal("exposed name should match")
	}
}
