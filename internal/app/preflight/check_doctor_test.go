package preflight

import (
	"testing"

	"github.com/kochabx/airlock/internal/controlplane"
)

func TestCheckManagementPlaneWarning(t *testing.T) {
	for name, c := range map[string]struct {
		cfg  controlplane.Config
		warn bool
	}{
		"stdio":               {controlplane.Config{}, false},
		"exposed shared port": {controlplane.Config{Listen: "0.0.0.0:8080"}, true},
		"loopback":            {controlplane.Config{Listen: "127.0.0.1:8080"}, false},
		"split":               {controlplane.Config{Listen: "0.0.0.0:8443", AdminListen: "0.0.0.0:9443"}, false},
	} {
		d := &checker{cfg: c.cfg}
		d.managementPlane()
		var got bool
		for _, f := range d.report().Checks {
			if f.Name == "management plane" && f.Status == checkWarn {
				got = true
			}
		}
		if got != c.warn {
			t.Errorf("%s: warn = %v, want %v", name, got, c.warn)
		}
	}
}
