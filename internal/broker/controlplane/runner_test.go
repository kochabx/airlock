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
