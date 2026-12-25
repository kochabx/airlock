package app

import (
	"context"
	"maps"
	"slices"
	"time"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/controlplane/plugin"
)

func (gw *Gateway) storeSecretProvider() func(ctx context.Context, name, key string) (string, error) {
	return func(ctx context.Context, name, key string) (string, error) {
		if gw.store == nil || gw.store.Upstreams == nil {
			return "", brokercp.ErrUpstreamDisabled
		}
		return gw.store.Upstreams.ResolveSecretKey(ctx, name, key)
	}
}

func (gw *Gateway) isStaticUpstream(name string) bool {
	_, ok := gw.currentStaticCfg().Upstreams[name]
	return ok
}

func (gw *Gateway) ProbeUpstream(ctx context.Context, name string) (brokercp.UpstreamProbeResult, error) {
	rt := gw.rt()
	source, ok := rt.downstreams[name]
	if !ok {
		uCfg, exists := rt.effectiveCfg.Upstreams[name]
		if !exists {
			return brokercp.UpstreamProbeResult{}, brokercp.ErrUpstreamNotFound
		}
		tmp := gw.newMCP(gw.rt().effectiveCfg, name, uCfg)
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

func (gw *Gateway) resolveUpstreamImages(ctx context.Context) error {
	var upStore brokercp.UpstreamStore
	if gw.store != nil {
		upStore = gw.store.Upstreams
	}
	return manage.ResolveImages(ctx, upStore, gw.runner, gw.isStaticUpstream, func() {
		gw.notifyPending(brokercp.PendingUpstreams)
	})
}

func (gw *Gateway) runnerWorkloads(ctx context.Context, cfg controlplane.Config,
	pluginBackends map[string]plugin.Loaded) ([]brokercp.RunnerWorkload, error) {
	var upStore brokercp.UpstreamStore
	if gw.store != nil {
		upStore = gw.store.Upstreams
	}
	return manage.BuildRunnerWorkloads(ctx, cfg, upStore, gw.Secrets, gw.Principal, pluginBackends)
}
