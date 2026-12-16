package manage

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/plugin"
	"github.com/kochabx/airlock/internal/secrets"
)

// UpstreamsOverlay applies dynamic upstreams from UpstreamStore onto the static YAML baseline.
type UpstreamsOverlay struct {
	Store  brokercp.UpstreamStore
	Logger *slog.Logger
}

// Name implements cpservice.OverlayProvider.
func (o *UpstreamsOverlay) Name() string { return "upstreams" }

// Revision implements cpservice.OverlayProvider.
func (o *UpstreamsOverlay) Revision(ctx context.Context) (string, error) {
	if o == nil || o.Store == nil {
		return "", nil
	}
	return o.Store.Revision(ctx)
}

// Apply implements cpservice.OverlayProvider.
func (o *UpstreamsOverlay) Apply(ctx context.Context, cfg controlplane.Config, starting bool) (controlplane.Config, string, error) {
	if o == nil || o.Store == nil {
		return cfg, "", nil
	}
	rev, err := o.Store.Revision(ctx)
	if err != nil {
		return cfg, "", fmt.Errorf("read dynamic upstreams revision: %w", err)
	}
	records, err := o.Store.List(ctx)
	if err != nil {
		return cfg, "", fmt.Errorf("list dynamic upstreams: %w", err)
	}

	out := cfg
	out.Upstreams = make(map[string]controlplane.Upstream, len(cfg.Upstreams)+len(records))
	for name, u := range cfg.Upstreams {
		u.Source = "yaml"
		out.Upstreams[name] = u
	}
	out.Rules = slices.Clone(cfg.Rules)

	for _, rec := range records {
		if !rec.Enabled && !starting {
			continue
		}
		if _, exists := out.Upstreams[rec.Name]; exists {
			if o.Logger != nil {
				o.Logger.Warn("dynamic upstream shadowed by static configuration", "upstream", rec.Name)
			}
			continue
		}
		u, err := UnmarshalDynamicUpstream(rec.Upstream)
		if err != nil {
			if o.Logger != nil {
				o.Logger.Warn("skipping invalid dynamic upstream record", "upstream", rec.Name, "error", err)
			}
			continue
		}
		if u.Transport == broker.TransportStdio && u.Container != nil && rec.ImageDigest == "" {
			if starting {
				rev = ""
				continue
			}
			return cfg, "", fmt.Errorf("image resolution pending for upstream %q", rec.Name)
		}
		if !rec.Enabled {
			continue
		}
		u.Source = "db"
		u.SecretVersion = rec.SecretVersion
		u.PinnedDigest = rec.ImageDigest
		if rec.HasSecret && u.SecretRef == "" && u.Transport != broker.TransportStdio {
			u.SecretRef = "store:" + rec.Name
		}
		controlplane.ApplyDefaultTLS(&u, cfg.TLS)
		out.Upstreams[rec.Name] = u

		if len(rec.Rules) > 0 {
			var rules []controlplane.Rule
			if err := json.Unmarshal(rec.Rules, &rules, json.RejectUnknownMembers(true)); err != nil {
				if o.Logger != nil {
					o.Logger.Warn("skipping invalid dynamic upstream rules", "upstream", rec.Name, "error", err)
				}
				continue
			}
			for _, r := range rules {
				r.Upstream = rec.Name
				out.Rules = append(out.Rules, r)
			}
		}
	}
	return out, rev, nil
}

// ResolveImages resolves missing OCI digests for container-backed dynamic upstreams.
func ResolveImages(
	ctx context.Context,
	store brokercp.UpstreamStore,
	runner brokercp.RunnerClient,
	isStatic func(string) bool,
	onResolved func(),
) error {
	if runner == nil || store == nil {
		return nil
	}
	records, err := store.List(ctx)
	if err != nil {
		return err
	}
	for _, rec := range records {
		if rec.ImageDigest != "" || (isStatic != nil && isStatic(rec.Name)) {
			continue
		}
		u, err := UnmarshalDynamicUpstream(rec.Upstream)
		if err != nil {
			return err
		}
		if u.Transport != broker.TransportStdio || u.Container == nil {
			continue
		}
		meta, err := runner.ResolveImage(ctx, u.Container.Image)
		if err != nil {
			return fmt.Errorf("resolve image for upstream %q: %w", rec.Name, err)
		}
		if meta.Digest == "" {
			return fmt.Errorf("runner returned no image digest for upstream %q", rec.Name)
		}
		err = store.ResolveDigest(ctx, rec, meta.Digest)
		switch {
		case errors.Is(err, brokercp.ErrUpstreamConflict), errors.Is(err, brokercp.ErrUpstreamNotFound):
			continue
		case err != nil:
			return err
		default:
			if onResolved != nil {
				onResolved()
			}
		}
	}
	return nil
}

// BuildRunnerWorkloads converts container upstreams in cfg into RunnerWorkloads.
func BuildRunnerWorkloads(
	ctx context.Context,
	cfg controlplane.Config,
	store brokercp.UpstreamStore,
	sec *secrets.Broker,
	principal broker.Principal,
	pluginBackends map[string]plugin.Loaded,
) ([]brokercp.RunnerWorkload, error) {
	var workloads []brokercp.RunnerWorkload
	for _, name := range slices.Sorted(maps.Keys(cfg.Upstreams)) {
		u := cfg.Upstreams[name]
		if u.Transport != broker.TransportStdio || u.Container == nil {
			continue
		}
		env := map[string]string{}
		if p, ok := pluginBackends[name]; ok {
			maps.Copy(env, p.Secrets)
		}
		maps.Copy(env, u.Container.Env)

		storePrefix := "store:" + name + "#"
		envStoreKeys := make(map[string]bool)
		for _, ref := range u.Container.SecretEnv {
			if k, ok := strings.CutPrefix(ref, storePrefix); ok {
				envStoreKeys[k] = true
			}
		}
		fileStoreKeys := make(map[string]bool)
		for _, s := range u.Container.Secrets {
			if k, ok := strings.CutPrefix(s.Ref, storePrefix); ok {
				if s.File != "" {
					fileStoreKeys[k] = true
				} else {
					envStoreKeys[k] = true
				}
			}
		}

		var dbSecrets map[string]string
		if u.Source == "db" && store != nil {
			kv, err := store.ResolveSecretMap(ctx, name)
			if err != nil {
				return nil, fmt.Errorf("upstream %q secrets: %w", name, err)
			}
			dbSecrets = kv
			for k, v := range kv {
				if !fileStoreKeys[k] || envStoreKeys[k] {
					env[k] = v
				}
			}
		}
		if len(u.Container.SecretEnv) > 0 && sec != nil {
			for envName, ref := range u.Container.SecretEnv {
				lease, err := sec.Lease(ctx, principal, ref)
				if err != nil {
					return nil, fmt.Errorf("upstream %q secret %s: %w", name, envName, err)
				}
				val := lease.Values["value"]
				if val == "" {
					val = lease.Values["token"]
				}
				_ = lease.Release(ctx)
				env[envName] = val
			}
		}
		var files map[string]string
		for _, s := range u.Container.Secrets {
			var val string
			var resolved bool
			if key, ok := strings.CutPrefix(s.Ref, storePrefix); ok {
				if v, found := dbSecrets[key]; found {
					val = v
					resolved = true
				} else if sec == nil {
					return nil, fmt.Errorf("upstream %q secret %q: key %q not found", name, s.Ref, key)
				}
			}
			if !resolved && sec != nil {
				lease, err := sec.Lease(ctx, principal, s.Ref)
				if err != nil {
					return nil, fmt.Errorf("upstream %q secret %q: %w", name, s.Ref, err)
				}
				val = lease.Values["value"]
				if val == "" {
					val = lease.Values["token"]
				}
				_ = lease.Release(ctx)
				resolved = true
			}
			if !resolved {
				continue
			}
			if s.File != "" {
				if files == nil {
					files = make(map[string]string)
				}
				files[s.File] = val
				if s.Env != "" {
					env[s.Env] = s.File
				}
			} else if s.Env != "" {
				env[s.Env] = val
			}
		}
		w := brokercp.RunnerWorkload{
			Name:         name,
			Image:        u.Container.Image,
			PinnedDigest: u.PinnedDigest,
			Args:         u.Container.Args,
			Network:      u.Container.Network,
			EgressAllow:  slices.Clone(u.Container.EgressAllow),
			MemoryMB:     u.Container.MemoryMB,
			CPUs:         u.Container.CPUs,
			PidsLimit:    u.Container.PidsLimit,
			Port:         u.Container.Port,
			Path:         u.Container.Path,
			Env:          env,
			Files:        files,
		}
		w.SpecHash = HashWorkloadSpec(w)
		workloads = append(workloads, w)
	}
	return workloads, nil
}
