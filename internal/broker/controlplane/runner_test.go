package controlplane

import "testing"

func TestParseEgressRule(t *testing.T) {
	cases := []struct {
		raw      string
		wantCIDR string
		wantPort int
		wantErr  bool
	}{
		{raw: "10.10.1.20", wantCIDR: "10.10.1.20/32", wantPort: 0},
		{raw: "10.10.1.20:27017", wantCIDR: "10.10.1.20/32", wantPort: 27017},
		{raw: "10.10.1.0/24", wantCIDR: "10.10.1.0/24", wantPort: 0},
		{raw: "10.10.1.5/24:27017", wantCIDR: "10.10.1.0/24", wantPort: 27017},
		{raw: " 192.168.1.10:6379 ", wantCIDR: "192.168.1.10/32", wantPort: 6379},
		{raw: "", wantErr: true},
		{raw: "10.10.1.20:0", wantErr: true},
		{raw: "10.10.1.20:70000", wantErr: true},
		{raw: "0.0.0.0/0", wantErr: true},
		{raw: "169.254.169.254", wantErr: true},
		{raw: "169.254.0.0/16:80", wantErr: true},
		{raw: "fd00::1", wantErr: true},
		{raw: "[fd00::1]:27017", wantErr: true},
		{raw: "not-an-ip", wantErr: true},
	}

	for _, tc := range cases {
		got, err := ParseEgressRule(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseEgressRule(%q): expected error, got %+v", tc.raw, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseEgressRule(%q): unexpected error: %v", tc.raw, err)
			continue
		}
		if got.CIDR != tc.wantCIDR || got.Port != tc.wantPort {
			t.Errorf("ParseEgressRule(%q) = %+v, want CIDR=%q Port=%d", tc.raw, got, tc.wantCIDR, tc.wantPort)
		}
	}
}

func TestValidateRunnerMounts(t *testing.T) {
	valid := []RunnerMount{
		{Kind: "secret", Name: "prod-kube", MountPath: "/etc/mcp/kubeconfig", Key: "config"},
		{Kind: "configMap", Name: "app.cfg-1", MountPath: "/etc/mcp/conf"},
	}
	if err := ValidateRunnerMounts(valid); err != nil {
		t.Fatalf("expected valid mounts, got %v", err)
	}

	invalid := [][]RunnerMount{
		{{Kind: "hostPath", Name: "a", MountPath: "/etc/mcp/a"}},
		{{Kind: "secret", Name: "airlock-secret", MountPath: "/etc/mcp/a"}},
		{{Kind: "secret", Name: "BAD_NAME", MountPath: "/etc/mcp/a"}},
		{{Kind: "secret", Name: "ok", MountPath: "relative/path"}},
		{{Kind: "secret", Name: "ok", MountPath: "/"}},
		{{Kind: "secret", Name: "ok", MountPath: "/etc/mcp/../escape"}},
		{{Kind: "secret", Name: "ok", MountPath: "/tmp/secret"}},
		{{Kind: "secret", Name: "ok", MountPath: "/airlock-bin/x"}},
		{{Kind: "secret", Name: "ok", MountPath: "/etc/passwd"}},
		{{Kind: "secret", Name: "ok", MountPath: "/etc/mcp/a", Key: "../bad"}},
		{
			{Kind: "secret", Name: "a", MountPath: "/etc/mcp"},
			{Kind: "secret", Name: "b", MountPath: "/etc/mcp/sub"},
		},
		{
			{Kind: "secret", Name: "a", MountPath: "/etc/mcp/a"},
			{Kind: "configMap", Name: "b", MountPath: "/etc/mcp/a"},
		},
	}
	for i, tc := range invalid {
		if err := ValidateRunnerMounts(tc); err == nil {
			t.Errorf("case %d: expected error for %+v", i, tc)
		}
	}

	tooMany := make([]RunnerMount, MaxRunnerMounts+1)
	for i := range tooMany {
		tooMany[i] = RunnerMount{Kind: "secret", Name: "s", MountPath: "/etc/mcp/" + string(rune('a'+i))}
	}
	if err := ValidateRunnerMounts(tooMany); err == nil {
		t.Fatal("expected error when exceeding MaxRunnerMounts")
	}
}
