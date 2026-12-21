package plans

import (
	"errors"
	"testing"

	"github.com/kochabx/airlock/internal/broker/iam"
)

func TestHashBindsArgumentsTargetAndPolicy(t *testing.T) {
	base, _ := Hash("awx.deploy", map[string]any{"release": "v1"}, "fp", "policy.v1")
	for _, other := range [][4]any{
		{"awx.deploy", map[string]any{"release": "v2"}, "fp", "policy.v1"},
		{"awx.deploy", map[string]any{"release": "v1"}, "fp2", "policy.v1"},
		{"awx.deploy", map[string]any{"release": "v1"}, "fp", "policy.v2"},
	} {
		got, _ := Hash(other[0].(string), other[1].(map[string]any), other[2].(string), other[3].(string))
		if got == base {
			t.Fatalf("hash ignored a change: %v", other)
		}
	}
}

func TestBreakGlassScope(t *testing.T) {
	p := Plan{State: Planned, Owner: "owner", ReviewScopes: map[string][]string{"namespace": {"production"}}}
	actor := Reviewer{
		Subject: "oncall", SystemRoles: []string{iam.RoleBreakGlass},
		AllowedScopes: map[string][]string{"namespace": {"staging"}},
	}
	if err := p.BreakGlassable(actor, "incident"); !errors.Is(err, ErrRole) {
		t.Fatalf("out-of-scope break-glass returned %v", err)
	}
	actor.AllowedScopes["namespace"] = []string{"staging", "production"}
	if err := p.BreakGlassable(actor, "incident"); err != nil {
		t.Fatalf("in-scope break-glass: %v", err)
	}
}
