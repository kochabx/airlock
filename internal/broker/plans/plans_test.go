package plans

import "testing"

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
