package manage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
)

// DefaultMaxDynamicUpstreams is the default cap on DB-managed upstreams.
const DefaultMaxDynamicUpstreams = 64

type dynamicUpstreamEnvelope struct {
	controlplane.Upstream
	LegacyAllowPrivate *bool `json:"allowPrivateNetwork,omitempty"`
	OpenAPI            *struct {
		controlplane.OpenAPI
		SpecData           string `json:"specData,omitempty"`
		LegacyAllowPrivate *bool  `json:"allowPrivateNetwork,omitempty"`
	} `json:"openapi,omitempty"`
}

func (env dynamicUpstreamEnvelope) toUpstream() controlplane.Upstream {
	u := env.Upstream
	if env.OpenAPI != nil {
		oa := env.OpenAPI.OpenAPI
		if env.OpenAPI.SpecData != "" {
			oa.SpecData = []byte(env.OpenAPI.SpecData)
		}
		u.OpenAPI = &oa
	}
	return u
}

func toDynamicUpstreamEnvelope(u controlplane.Upstream) dynamicUpstreamEnvelope {
	env := dynamicUpstreamEnvelope{
		Upstream: u,
	}
	if u.OpenAPI != nil {
		env.OpenAPI = &struct {
			controlplane.OpenAPI
			SpecData           string `json:"specData,omitempty"`
			LegacyAllowPrivate *bool  `json:"allowPrivateNetwork,omitempty"`
		}{
			OpenAPI:  *u.OpenAPI,
			SpecData: string(u.OpenAPI.SpecData),
		}
	}
	return env
}

// UnmarshalDynamicUpstream decodes a stored JSON upstream record into controlplane.Upstream.
func UnmarshalDynamicUpstream(raw []byte, opts ...json.Options) (controlplane.Upstream, error) {
	var env dynamicUpstreamEnvelope
	if err := json.Unmarshal(raw, &env, opts...); err != nil {
		return controlplane.Upstream{}, err
	}
	return env.toUpstream(), nil
}

// MarshalDynamicUpstream encodes a controlplane.Upstream for durable storage.
func MarshalDynamicUpstream(u controlplane.Upstream) ([]byte, error) {
	return json.Marshal(toDynamicUpstreamEnvelope(u))
}

// HashWorkloadSpec computes a deterministic digest of a RunnerWorkload specification.
func HashWorkloadSpec(w brokercp.RunnerWorkload) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%s|%s|%d|%g|%d|%d|%s\n",
		w.Name, w.Image, w.PinnedDigest, w.Network, w.MemoryMB, w.CPUs, w.PidsLimit, w.Port, w.Path)
	for _, a := range w.Args {
		_, _ = fmt.Fprintf(h, "arg:%s\n", a)
	}
	for _, e := range w.EgressAllow {
		_, _ = fmt.Fprintf(h, "egress:%s\n", e)
	}
	for _, k := range slices.Sorted(maps.Keys(w.Env)) {
		_, _ = fmt.Fprintf(h, "env:%s=%s\n", k, w.Env[k])
	}
	for _, m := range w.Mounts {
		_, _ = fmt.Fprintf(h, "mount:%s:%s:%s:%s\n", m.Kind, m.Name, m.Key, m.MountPath)
	}
	return hex.EncodeToString(h.Sum(nil))
}
