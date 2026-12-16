package app

import (
	"context"
	"maps"
	"slices"
	"time"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/plugin"
	"github.com/kochabx/airlock/internal/controlplane/manage"
)

func (gw *Gateway) storeSecretProvider() func(ctx context.Context, name, key string) (string, error) {
	return func(ctx context.Context, name, key string) (string, error) {
		if gw.store == nil || gw.store.Upstreams == nil {
			return "", brokercp.ErrUpstreamDisabled
		}
		return gw.store.Upstreams.ResolveSecretKey(ctx, name, key)
	}
}

func (gw *Gateway) UpstreamCapabilities(ctx context.Context) brokercp.UpstreamCapabilities {
	return gw.upstreamsSvc.Capabilities(ctx)
}

func (gw *Gateway) isStaticUpstream(name string) bool {
	_, ok := gw.currentStaticCfg().Upstreams[name]
	return ok
}

func (gw *Gateway) ListDynamicUpstreams(ctx context.Context) ([]brokercp.UpstreamRecord, error) {
	return gw.upstreamsSvc.List(ctx)
}

func (gw *Gateway) GetDynamicUpstream(ctx context.Context, name string) (brokercp.UpstreamRecord, error) {
	return gw.upstreamsSvc.Get(ctx, name)
}

func (gw *Gateway) CreateDynamicUpstream(
	ctx context.Context,
	name string,
	enabled bool,
	u controlplane.Upstream,
	rules []controlplane.Rule,
	secretKV map[string]string,
	actor string,
) (brokercp.UpstreamRecord, error) {
	return gw.upstreamsSvc.Create(ctx, name, enabled, u, rules, secretKV, actor)
}

func (gw *Gateway) UpdateDynamicUpstream(
	ctx context.Context,
	name string,
	expectedVersion int64,
	enabled bool,
	u controlplane.Upstream,
	rules []controlplane.Rule,
	secretAction brokercp.UpstreamSecretAction,
	secretUpdates map[string]string,
	secretDeletes []string,
	actor string,
) (brokercp.UpstreamRecord, error) {
	return gw.upstreamsSvc.Update(ctx, name, expectedVersion, enabled, u, rules, secretAction, secretUpdates, secretDeletes, actor)
}

func (gw *Gateway) DeleteDynamicUpstream(ctx context.Context, name, actor string) error {
	return gw.upstreamsSvc.Delete(ctx, name, actor)
}

func (gw *Gateway) ProbeUpstream(ctx context.Context, name string) (brokercp.UpstreamProbeResult, error) {
	rt := gw.rt()
	source, ok := rt.downstreams[name]
	if !ok {
		uCfg, exists := rt.config.Upstreams[name]
		if !exists {
			return brokercp.UpstreamProbeResult{}, brokercp.ErrUpstreamNotFound
		}
		tmp := gw.newMCP(name, uCfg, nil)
		probeCtx, cancel := context.WithTimeout(ctx, statusProbeTimeout)
		defer cancel()
		start := time.Now()
		if err := tmp.Start(probeCtx); err != nil {
			_ = tmp.Stop()
			return brokercp.UpstreamProbeResult{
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
		return brokercp.UpstreamProbeResult{
			Healthy:     false,
			LatencyMS:   time.Since(start).Milliseconds(),
			ImageDigest: source.Settings.PinnedDigest,
			Error:       sanitizeStatusError(err),
		}, nil
	}
	toolsMap, err := source.ListTools(probeCtx)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return brokercp.UpstreamProbeResult{
			Healthy:     false,
			LatencyMS:   latency,
			ImageDigest: source.Settings.PinnedDigest,
			Error:       sanitizeStatusError(err),
		}, nil
	}
	tools := make([]brokercp.UpstreamProbeTool, 0, len(toolsMap))
	for _, toolName := range slices.Sorted(maps.Keys(toolsMap)) {
		tools = append(tools, brokercp.UpstreamProbeTool{Name: toolName})
	}
	return brokercp.UpstreamProbeResult{
		Healthy:     true,
		LatencyMS:   latency,
		ImageDigest: source.Settings.PinnedDigest,
		Tools:       tools,
	}, nil
}

func (gw *Gateway) UpgradeUpstream(ctx context.Context, name, newImage, actor string) (brokercp.UpstreamRecord, error) {
	return gw.upstreamsSvc.Upgrade(ctx, name, newImage, actor)
}

func (gw *Gateway) resolveUpstreamImages(ctx context.Context) error {
	var upStore brokercp.UpstreamStore
	if gw.store != nil {
		upStore = gw.store.Upstreams
	}
	return manage.ResolveImages(ctx, upStore, gw.runner, gw.isStaticUpstream, func() {
		gw.notifyPending(brokercp.PendingUpstreams)
	})
}

func (gw *Gateway) runnerWorkloads(ctx context.Context, cfg controlplane.Config, pluginBackends map[string]plugin.Loaded) ([]brokercp.RunnerWorkload, error) {
	var upStore brokercp.UpstreamStore
	if gw.store != nil {
		upStore = gw.store.Upstreams
	}
	return manage.BuildRunnerWorkloads(ctx, cfg, upStore, gw.Secrets, gw.Principal, pluginBackends)
}

func (gw *Gateway) ListUpstreamHistory(ctx context.Context, name string) ([]brokercp.UpstreamHistoryEntry, error) {
	return gw.upstreamsSvc.ListHistory(ctx, name)
}

func (gw *Gateway) RollbackUpstream(ctx context.Context, name string, targetVersion int64, actor string) (brokercp.UpstreamRecord, error) {
	return gw.upstreamsSvc.Rollback(ctx, name, targetVersion, actor)
}
