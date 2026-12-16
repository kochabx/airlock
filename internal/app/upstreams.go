package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/plugin"
)

const defaultMaxDynamicUpstreams = 64

type dynamicUpstreamEnvelope struct {
	controlplane.Upstream
	AllowPrivateNetwork bool `json:"allowPrivateNetwork,omitempty"`
	OpenAPI             *struct {
		controlplane.OpenAPI
		SpecData string `json:"specData,omitempty"`
	} `json:"openapi,omitempty"`
}

func unmarshalDynamicUpstream(raw []byte, opts ...json.Options) (controlplane.Upstream, error) {
	var env dynamicUpstreamEnvelope
	if err := json.Unmarshal(raw, &env, opts...); err != nil {
		return controlplane.Upstream{}, err
	}
	u := env.Upstream
	u.AllowPrivateNetwork = env.AllowPrivateNetwork
	if env.OpenAPI != nil {
		oa := env.OpenAPI.OpenAPI
		if env.OpenAPI.SpecData != "" {
			oa.SpecData = []byte(env.OpenAPI.SpecData)
		}
		if oa.AllowPrivateNetwork {
			u.AllowPrivateNetwork = true
		}
		u.OpenAPI = &oa
	}
	return u, nil
}

func marshalDynamicUpstream(u controlplane.Upstream) ([]byte, error) {
	env := dynamicUpstreamEnvelope{
		Upstream:            u,
		AllowPrivateNetwork: u.AllowPrivateNetwork,
	}
	if u.OpenAPI != nil {
		env.OpenAPI = &struct {
			controlplane.OpenAPI
			SpecData string `json:"specData,omitempty"`
		}{
			OpenAPI:  *u.OpenAPI,
			SpecData: string(u.OpenAPI.SpecData),
		}
	}
	return json.Marshal(env)
}

func (gw *Gateway) applyUpstreamOverlay(ctx context.Context, cfg controlplane.Config, starting bool) (controlplane.Config, string, error) {
	if gw.store == nil || gw.store.Upstreams == nil {
		return cfg, "", nil
	}
	rev, err := gw.store.Upstreams.Revision(ctx)
	if err != nil {
		return cfg, "", fmt.Errorf("read dynamic upstreams revision: %w", err)
	}
	records, err := gw.store.Upstreams.List(ctx)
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
			gw.logger.Warn("dynamic upstream shadowed by static configuration", "upstream", rec.Name)
			continue
		}
		u, err := unmarshalDynamicUpstream(rec.Upstream)
		if err != nil {
			gw.logger.Warn("skipping invalid dynamic upstream record", "upstream", rec.Name, "error", err)
			continue
		}
		if u.Transport == broker.TransportStdio && u.Container != nil && rec.ImageDigest == "" {
			if starting {
				// A committed write may have survived a restart before digest
				// resolution. Let the worker finish it after startup.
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
		out.Upstreams[rec.Name] = u

		if len(rec.Rules) > 0 {
			var rules []controlplane.Rule
			if err := json.Unmarshal(rec.Rules, &rules, json.RejectUnknownMembers(true)); err != nil {
				gw.logger.Warn("skipping invalid dynamic upstream rules", "upstream", rec.Name, "error", err)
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

func (gw *Gateway) storeSecretProvider() func(ctx context.Context, name, key string) (string, error) {
	return func(ctx context.Context, name, key string) (string, error) {
		if gw.store == nil || gw.store.Upstreams == nil {
			return "", broker.ErrUpstreamDisabled
		}
		return gw.store.Upstreams.ResolveSecretKey(ctx, name, key)
	}
}

// UpstreamCapabilities reports what dynamic upstream features are available on this gateway.
func (gw *Gateway) UpstreamCapabilities(ctx context.Context) broker.UpstreamCapabilities {
	enabled := gw.store != nil && gw.store.Upstreams != nil
	var isolated, encrypted, allowHost bool
	var driver string
	if enabled {
		encrypted = gw.store.Upstreams.HasEncryption()
	}
	if gw.runner != nil {
		if rcaps, err := gw.runner.Capabilities(ctx); err == nil {
			driver = rcaps.Driver
			isolated = rcaps.IsolatedNetwork
			allowHost = rcaps.AllowHostNetwork
		}
	}
	return broker.UpstreamCapabilities{
		Enabled:           enabled,
		ContainerEnabled:  enabled && gw.runner != nil,
		RunnerDriver:      driver,
		IsolatedNetwork:   isolated,
		AllowHostNetwork:  allowHost,
		EncryptionEnabled: encrypted,
		MaxUpstreams:      defaultMaxDynamicUpstreams,
	}
}

func (gw *Gateway) ensureUpstreamsStore() error {
	if gw.store == nil || gw.store.Upstreams == nil {
		return broker.ErrUpstreamDisabled
	}
	return nil
}

func (gw *Gateway) isStaticUpstream(name string) bool {
	_, ok := gw.currentStaticCfg().Upstreams[name]
	return ok
}

// ListDynamicUpstreams returns all DB-managed upstreams (without secret values).
func (gw *Gateway) ListDynamicUpstreams(ctx context.Context) ([]broker.UpstreamRecord, error) {
	if err := gw.ensureUpstreamsStore(); err != nil {
		return nil, err
	}
	records, err := gw.store.Upstreams.List(ctx)
	if err != nil {
		return nil, err
	}
	for i := range records {
		if gw.isStaticUpstream(records[i].Name) {
			records[i].Shadowed = true
		}
	}
	return records, nil
}

// GetDynamicUpstream returns one DB-managed upstream by name.
func (gw *Gateway) GetDynamicUpstream(ctx context.Context, name string) (broker.UpstreamRecord, error) {
	if err := gw.ensureUpstreamsStore(); err != nil {
		return broker.UpstreamRecord{}, err
	}
	rec, err := gw.store.Upstreams.Get(ctx, name)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	if gw.isStaticUpstream(name) {
		rec.Shadowed = true
	}
	return rec, nil
}

// CreateDynamicUpstream validates and persists a new DB-managed upstream.
func (gw *Gateway) CreateDynamicUpstream(
	ctx context.Context,
	name string,
	enabled bool,
	u controlplane.Upstream,
	rules []controlplane.Rule,
	secretKV map[string]string,
	actor string,
) (broker.UpstreamRecord, error) {
	if err := gw.ensureUpstreamsStore(); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if gw.isStaticUpstream(name) {
		return broker.UpstreamRecord{}, broker.ErrUpstreamStaticConflict
	}
	if err := controlplane.ValidateDynamicUpstream(gw.cfg, name, &u, rules); err != nil {
		return broker.UpstreamRecord{}, fmt.Errorf("%w: %v", broker.ErrUpstreamInvalid, err)
	}
	if u.Transport == broker.TransportStdio && gw.runner == nil {
		return broker.UpstreamRecord{}, fmt.Errorf("%w: container upstreams require airlock runner (set AIRLOCK_RUNNER_ENDPOINT)", broker.ErrUpstreamInvalid)
	}
	if len(secretKV) > 0 && !gw.store.Upstreams.HasEncryption() {
		return broker.UpstreamRecord{}, broker.ErrUpstreamEncryptionRequired
	}
	uJSON, err := marshalDynamicUpstream(u)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	rJSON, err := json.Marshal(rules)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	rec := broker.UpstreamRecord{
		Name:        name,
		Enabled:     enabled,
		ImageDigest: u.PinnedDigest,
		Upstream:    uJSON,
		Rules:       rJSON,
	}
	created, err := gw.store.Upstreams.Create(ctx, rec, secretKV, actor, defaultMaxDynamicUpstreams)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	gw.auditUpstreamChange(ctx, actor, "upstream.create", name, fmt.Sprintf("transport=%s enabled=%v", u.Transport, enabled))
	gw.syncAfterUpstreamChange()
	return created, nil
}

// UpdateDynamicUpstream validates and CAS-updates a DB-managed upstream.
func (gw *Gateway) UpdateDynamicUpstream(
	ctx context.Context,
	name string,
	expectedVersion int64,
	enabled bool,
	u controlplane.Upstream,
	rules []controlplane.Rule,
	secretAction broker.UpstreamSecretAction,
	secretUpdates map[string]string,
	secretDeletes []string,
	actor string,
) (broker.UpstreamRecord, error) {
	if err := gw.ensureUpstreamsStore(); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if gw.isStaticUpstream(name) {
		return broker.UpstreamRecord{}, broker.ErrUpstreamStaticConflict
	}
	if err := controlplane.ValidateDynamicUpstream(gw.cfg, name, &u, rules); err != nil {
		return broker.UpstreamRecord{}, fmt.Errorf("%w: %v", broker.ErrUpstreamInvalid, err)
	}
	if u.Transport == broker.TransportStdio && gw.runner == nil {
		return broker.UpstreamRecord{}, fmt.Errorf("%w: container upstreams require airlock runner (set AIRLOCK_RUNNER_ENDPOINT)", broker.ErrUpstreamInvalid)
	}
	if len(secretUpdates) > 0 && !gw.store.Upstreams.HasEncryption() {
		return broker.UpstreamRecord{}, broker.ErrUpstreamEncryptionRequired
	}
	uJSON, err := marshalDynamicUpstream(u)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	rJSON, err := json.Marshal(rules)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	rec := broker.UpstreamRecord{
		Name:        name,
		Enabled:     enabled,
		ImageDigest: u.PinnedDigest,
		Upstream:    uJSON,
		Rules:       rJSON,
	}
	update := gw.store.Upstreams.UpdateImage
	if rec.ImageDigest == "" && u.Transport == broker.TransportStdio && u.Container != nil {
		current, err := gw.store.Upstreams.Get(ctx, name)
		if err != nil {
			return broker.UpstreamRecord{}, err
		}
		old, err := unmarshalDynamicUpstream(current.Upstream)
		if err != nil {
			return broker.UpstreamRecord{}, err
		}
		if old.Container != nil && old.Container.Image == u.Container.Image {
			update = gw.store.Upstreams.Update
		}
	}
	updated, err := update(ctx, rec, expectedVersion, secretAction, secretUpdates, secretDeletes, actor)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	gw.auditUpstreamChange(ctx, actor, "upstream.update", name, fmt.Sprintf("version=%d enabled=%v", updated.Version, enabled))
	gw.syncAfterUpstreamChange()
	return updated, nil
}

// DeleteDynamicUpstream deletes a DB-managed upstream.
func (gw *Gateway) DeleteDynamicUpstream(ctx context.Context, name, actor string) error {
	if err := gw.ensureUpstreamsStore(); err != nil {
		return err
	}
	if gw.isStaticUpstream(name) {
		return broker.ErrUpstreamStaticConflict
	}
	if err := gw.store.Upstreams.Delete(ctx, name); err != nil {
		return err
	}
	gw.auditUpstreamChange(ctx, actor, "upstream.delete", name, "")
	gw.syncAfterUpstreamChange()
	return nil
}

// ProbeUpstream probes a live upstream (YAML or DB) and returns health, latency, and discovered tools.
func (gw *Gateway) ProbeUpstream(ctx context.Context, name string) (broker.UpstreamProbeResult, error) {
	rt := gw.rt()
	source, ok := rt.downstreams[name]
	if !ok {
		uCfg, exists := rt.config.Upstreams[name]
		if !exists {
			return broker.UpstreamProbeResult{}, broker.ErrUpstreamNotFound
		}
		tmp := gw.newMCP(name, uCfg, nil)
		probeCtx, cancel := context.WithTimeout(ctx, statusProbeTimeout)
		defer cancel()
		start := time.Now()
		if err := tmp.Start(probeCtx); err != nil {
			_ = tmp.Stop()
			return broker.UpstreamProbeResult{
				Healthy:     false,
				LatencyMS:   time.Since(start).Milliseconds(),
				ImageDigest: tmp.Settings.PinnedDigest,
				Error:       sanitizeStatusError(err),
			}, nil
		}
		defer func() { _ = tmp.Stop() }()
		source = tmp
	}
	probeCtx, cancel := context.WithTimeout(ctx, statusProbeTimeout)
	defer cancel()
	start := time.Now()
	if err := source.Health(probeCtx); err != nil {
		return broker.UpstreamProbeResult{
			Healthy:     false,
			LatencyMS:   time.Since(start).Milliseconds(),
			ImageDigest: source.Settings.PinnedDigest,
			Error:       sanitizeStatusError(err),
		}, nil
	}
	toolsMap, err := source.ListTools(probeCtx)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return broker.UpstreamProbeResult{
			Healthy:     false,
			LatencyMS:   latency,
			ImageDigest: source.Settings.PinnedDigest,
			Error:       sanitizeStatusError(err),
		}, nil
	}
	tools := make([]broker.UpstreamProbeTool, 0, len(toolsMap))
	for _, toolName := range slices.Sorted(maps.Keys(toolsMap)) {
		tools = append(tools, broker.UpstreamProbeTool{Name: toolName})
	}
	return broker.UpstreamProbeResult{
		Healthy:     true,
		LatencyMS:   latency,
		ImageDigest: source.Settings.PinnedDigest,
		Tools:       tools,
	}, nil
}

// UpgradeUpstream records the desired image and schedules digest resolution.
func (gw *Gateway) UpgradeUpstream(ctx context.Context, name, newImage, actor string) (broker.UpstreamRecord, error) {
	if err := gw.ensureUpstreamsStore(); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if gw.isStaticUpstream(name) {
		return broker.UpstreamRecord{}, broker.ErrUpstreamStaticConflict
	}
	rec, err := gw.store.Upstreams.Get(ctx, name)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	u, err := unmarshalDynamicUpstream(rec.Upstream)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	if u.Transport != broker.TransportStdio || u.Container == nil {
		return broker.UpstreamRecord{}, fmt.Errorf("%w: upgrade is only supported for stdio container upstreams", broker.ErrUpstreamInvalid)
	}
	if gw.runner == nil {
		return broker.UpstreamRecord{}, fmt.Errorf("%w: container upstreams require airlock runner", broker.ErrUpstreamInvalid)
	}
	if newImage != "" {
		u.Container.Image = newImage
	}
	var rules []controlplane.Rule
	if len(rec.Rules) > 0 {
		if err := json.Unmarshal(rec.Rules, &rules, json.RejectUnknownMembers(true)); err != nil {
			return broker.UpstreamRecord{}, err
		}
	}
	if err := controlplane.ValidateDynamicUpstream(gw.cfg, name, &u, rules); err != nil {
		return broker.UpstreamRecord{}, fmt.Errorf("%w: %v", broker.ErrUpstreamInvalid, err)
	}
	raw, err := marshalDynamicUpstream(u)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	rec.Upstream = raw
	rec.ImageDigest = ""
	updated, err := gw.store.Upstreams.UpdateImage(ctx, rec, rec.Version, broker.SecretKeep, nil, nil, actor)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	gw.auditUpstreamChange(ctx, actor, "upstream.upgrade", name, "image="+u.Container.Image)
	gw.syncAfterUpstreamChange()
	return updated, nil
}

func (gw *Gateway) resolveUpstreamImages(ctx context.Context) error {
	if gw.runner == nil || gw.store.Upstreams == nil {
		return nil
	}
	records, err := gw.store.Upstreams.List(ctx)
	if err != nil {
		return err
	}
	for _, rec := range records {
		if rec.ImageDigest != "" || gw.isStaticUpstream(rec.Name) {
			continue
		}
		u, err := unmarshalDynamicUpstream(rec.Upstream)
		if err != nil {
			return err
		}
		if u.Transport != broker.TransportStdio || u.Container == nil {
			continue
		}
		meta, err := gw.runner.ResolveImage(ctx, u.Container.Image)
		if err != nil {
			return fmt.Errorf("resolve image for upstream %q: %w", rec.Name, err)
		}
		if meta.Digest == "" {
			return fmt.Errorf("runner returned no image digest for upstream %q", rec.Name)
		}
		err = gw.store.Upstreams.ResolveDigest(ctx, rec, meta.Digest)
		switch {
		case errors.Is(err, broker.ErrUpstreamConflict), errors.Is(err, broker.ErrUpstreamNotFound):
			// An edit or a different replica superseded this resolution.
			continue
		case err != nil:
			return err
		default:
			gw.notifyPending(broker.PendingUpstreams)
		}
	}
	return nil
}

func (gw *Gateway) runnerWorkloads(ctx context.Context, cfg controlplane.Config, pluginBackends map[string]plugin.Loaded) ([]broker.RunnerWorkload, error) {
	var workloads []broker.RunnerWorkload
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
		if u.Source == "db" && gw.store != nil && gw.store.Upstreams != nil {
			kv, err := gw.store.Upstreams.ResolveSecretMap(ctx, name)
			if err != nil {
				return nil, fmt.Errorf("upstream %q secrets: %w", name, err)
			}
			maps.Copy(env, kv)
		}
		if len(u.Container.SecretEnv) > 0 && gw.Secrets != nil {
			for envName, ref := range u.Container.SecretEnv {
				lease, err := gw.Secrets.Lease(ctx, gw.Principal, ref)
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
		w := broker.RunnerWorkload{
			Name:         name,
			Image:        u.Container.Image,
			PinnedDigest: u.PinnedDigest,
			Args:         u.Container.Args,
			Network:      u.Container.Network,
			MemoryMB:     u.Container.MemoryMB,
			CPUs:         u.Container.CPUs,
			PidsLimit:    u.Container.PidsLimit,
			Port:         u.Container.Port,
			Path:         u.Container.Path,
			Env:          env,
		}
		w.SpecHash = hashWorkloadSpec(w)
		workloads = append(workloads, w)
	}
	return workloads, nil
}

func hashWorkloadSpec(w broker.RunnerWorkload) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%s|%s|%d|%g|%d|%d|%s\n",
		w.Name, w.Image, w.PinnedDigest, w.Network, w.MemoryMB, w.CPUs, w.PidsLimit, w.Port, w.Path)
	for _, a := range w.Args {
		_, _ = fmt.Fprintf(h, "arg:%s\n", a)
	}
	for _, k := range slices.Sorted(maps.Keys(w.Env)) {
		_, _ = fmt.Fprintf(h, "env:%s=%s\n", k, w.Env[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ListUpstreamHistory returns version history for a DB-managed upstream.
func (gw *Gateway) ListUpstreamHistory(ctx context.Context, name string) ([]broker.UpstreamHistoryEntry, error) {
	if err := gw.ensureUpstreamsStore(); err != nil {
		return nil, err
	}
	return gw.store.Upstreams.ListHistory(ctx, name)
}

// RollbackUpstream rolls back a DB-managed upstream to a historical version.
func (gw *Gateway) RollbackUpstream(ctx context.Context, name string, targetVersion int64, actor string) (broker.UpstreamRecord, error) {
	if err := gw.ensureUpstreamsStore(); err != nil {
		return broker.UpstreamRecord{}, err
	}
	if gw.isStaticUpstream(name) {
		return broker.UpstreamRecord{}, broker.ErrUpstreamStaticConflict
	}
	rec, err := gw.store.Upstreams.Rollback(ctx, name, targetVersion, actor)
	if err != nil {
		return broker.UpstreamRecord{}, err
	}
	gw.auditUpstreamChange(ctx, actor, "upstream.rollback", name, fmt.Sprintf("target=%d version=%d", targetVersion, rec.Version))
	gw.syncAfterUpstreamChange()
	return rec, nil
}

func (gw *Gateway) syncAfterUpstreamChange() {
	gw.requestSync("upstreams", broker.PendingUpstreams)
}

func (gw *Gateway) auditUpstreamChange(ctx context.Context, actor, action, name, detail string) {
	sink, ok := gw.alerts.Load().(alertSink)
	if !ok || sink.Sink == nil {
		return
	}
	actx, cancel := context.WithTimeout(ctx, shortTimeout)
	defer cancel()
	_ = sink.Write(actx, audit.Event{
		Time:      time.Now().UTC(),
		TraceID:   uuid.NewV7().String(),
		Principal: actor,
		Agent:     broker.AgentConsole,
		Tool:      "upstream/" + name,
		Decision:  string(broker.DecisionAllow),
		Reason:    detail,
		Result:    action,
	})
}
