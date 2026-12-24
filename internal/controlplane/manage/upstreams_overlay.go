package manage

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"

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
func (o *UpstreamsOverlay) Name() string { return brokercp.DomainUpstreams }

// Revision implements cpservice.OverlayProvider.
func (o *UpstreamsOverlay) Revision(ctx context.Context) (string, error) {
	if o == nil || o.Store == nil {
		return "", nil
	}
	return o.Store.Revision(ctx)
}

// Apply implements cpservice.OverlayProvider.
func (o *UpstreamsOverlay) Apply(ctx context.Context, cfg controlplane.Config, _ bool) (controlplane.Config, string, error) {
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
		u.Source = brokercp.SourceYAML
		out.Upstreams[name] = u
	}
	out.Rules = slices.Clone(cfg.Rules)
	var pendingImage bool

	for _, rec := range records {
		if !rec.Enabled {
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
			pendingImage = true
			if o.Logger != nil {
				o.Logger.Warn("image resolution pending", "upstream", rec.Name)
			}
			continue
		}
		u.Source = brokercp.SourceDB
		u.SecretVersion = rec.SecretVersion
		u.PinnedDigest = rec.ImageDigest
		if rec.HasSecret && u.SecretRef == "" && u.Transport != broker.TransportStdio {
			u.SecretRef = broker.SecretPrefixStore + rec.Name
		}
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
	if pendingImage {
		rev += ":pending"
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
	var failures []error
	for _, rec := range records {
		if !rec.Enabled || rec.ImageDigest != "" || (isStatic != nil && isStatic(rec.Name)) {
			continue
		}
		u, err := UnmarshalDynamicUpstream(rec.Upstream)
		if err != nil {
			failures = append(failures, fmt.Errorf("read upstream %q: %w", rec.Name, err))
			continue
		}
		if u.Transport != broker.TransportStdio || u.Container == nil {
			continue
		}
		meta, err := runner.ResolveImage(ctx, u.Container.Image)
		if err != nil {
			failures = append(failures, fmt.Errorf("resolve image for upstream %q: %w", rec.Name, err))
			continue
		}
		if meta.Digest == "" {
			failures = append(failures, fmt.Errorf("runner returned no image digest for upstream %q", rec.Name))
			continue
		}
		err = store.ResolveDigest(ctx, rec, meta.Digest)
		switch {
		case errors.Is(err, brokercp.ErrUpstreamConflict), errors.Is(err, brokercp.ErrUpstreamNotFound):
			continue
		case err != nil:
			failures = append(failures, err)
		default:
			if onResolved != nil {
				onResolved()
			}
		}
	}
	return errors.Join(failures...)
}

// PrepareRunnerDiscovery starts missing workloads before an offline scan.
func PrepareRunnerDiscovery(ctx context.Context, cfg controlplane.Config, names []string, rc brokercp.RunnerClient) error {
	var status map[string]brokercp.UpstreamRuntimeState
	for _, name := range names {
		upstream := cfg.Upstreams[name]
		if upstream.Transport != broker.TransportStdio || upstream.Container == nil {
			continue
		}
		if status == nil {
			var err error
			status, err = rc.Status(ctx)
			if err != nil {
				return err
			}
		}
		if _, running := status[name]; running {
			continue
		}
		workloads, err := BuildRunnerWorkloads(ctx, cfg, nil, nil, broker.Principal{}, nil)
		if err != nil {
			return err
		}
		return rc.Reconcile(ctx, 0, workloads)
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
		if u.Source == brokercp.SourceDB && store != nil {
			kv, err := store.ResolveSecretMap(ctx, name)
			if err != nil {
				return nil, fmt.Errorf("upstream %q secrets: %w", name, err)
			}
			maps.Copy(env, kv)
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
			Mounts:       slices.Clone(u.Container.Mounts),
		}
		w.SpecHash = HashWorkloadSpec(w)
		workloads = append(workloads, w)
	}
	return workloads, nil
}
