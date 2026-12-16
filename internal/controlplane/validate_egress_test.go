package controlplane

import (
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

func TestCheckUpstreamEgressAllow(t *testing.T) {
	t.Run("isolated allows valid rules", func(t *testing.T) {
		u := &Upstream{
			Transport: broker.TransportStdio,
			Container: &Container{
				Image:       "ghcr.io/example/mcp:v1",
				Network:     "isolated",
				EgressAllow: []string{"10.10.1.20:27017", "10.10.2.0/24"},
			},
		}
		if err := checkUpstream("", "mongo", u, nil); err != nil {
			t.Fatalf("expected valid egressAllow, got: %v", err)
		}
	})

	t.Run("non-isolated rejects egressAllow", func(t *testing.T) {
		for _, netMode := range []string{"", "none", "host"} {
			u := &Upstream{
				Transport: broker.TransportStdio,
				Container: &Container{
					Image:       "ghcr.io/example/mcp:v1",
					Network:     netMode,
					EgressAllow: []string{"10.10.1.20:27017"},
				},
			}
			err := checkUpstream("", "mongo", u, nil)
			if err == nil || !strings.Contains(err.Error(), "only supported when network is isolated") {
				t.Fatalf("network=%q: expected isolated error, got: %v", netMode, err)
			}
		}
	})

	t.Run("invalid egressAllow rule rejected", func(t *testing.T) {
		u := &Upstream{
			Transport: broker.TransportStdio,
			Container: &Container{
				Image:       "ghcr.io/example/mcp:v1",
				Network:     "isolated",
				EgressAllow: []string{"169.254.169.254:80"},
			},
		}
		if err := checkUpstream("", "mongo", u, nil); err == nil {
			t.Fatal("expected error for link-local egressAllow rule")
		}
	})
}
