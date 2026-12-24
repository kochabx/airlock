package manage

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/exports"
)

const registryProbeTimeout = 5 * time.Second

// RegistryFor lists the live tools p may see; administrators and auditors also
// see discovered downstream tools that are pending review, rejected, or not yet
// exposed by an export rule.
func RegistryFor(
	ctx context.Context,
	p broker.Principal,
	cfg *controlplane.Config,
	catalog *exports.Catalog,
	downstreams map[string]*connector.MCP,
	toolReviews brokercp.ReviewStore,
) (brokercp.RegistryView, error) {
	if cfg == nil || catalog == nil {
		return brokercp.RegistryView{}, errors.New("no configuration is serving")
	}
	canInspectAll := slices.Contains(p.SystemRoles, iam.RoleAdmin) || slices.Contains(p.SystemRoles, iam.RoleAuditor)
	view := brokercp.RegistryView{Tools: []brokercp.RegistryTool{}}
	seen := map[string]bool{}
	for b := range catalog.Each(exports.KindTool) {
		meta := b.Meta
		available := broker.Visible(meta, p)
		if !available && !canInspectAll {
			continue
		}
		seen[meta.Connector+"\x00"+meta.Downstream] = true
		status := "available"
		if !available {
			status = "restricted"
		}
		tool := brokercp.RegistryTool{
			Name: meta.Name, Description: meta.Description, Upstream: meta.Connector,
			Protocol: upstreamProtocol(cfg.Upstreams[meta.Connector]), Access: string(meta.Access), Scope: meta.Scope,
			ScopeArg: meta.ScopeArg, Impact: meta.Impact, Approval: meta.Approval,
			Aliases: slices.Clone(meta.Aliases), Keywords: slices.Clone(meta.Keywords),
			Roles: meta.Roles, InputSchema: meta.InputSchema,
			Available: available, Status: status,
		}
		if canInspectAll {
			tool.Timeout = b.Limits.Timeout
			tool.Retries = b.Limits.Retries
			tool.Concurrency = b.Limits.Concurrency
			tool.Rate = b.Limits.Rate
			tool.MaxBytes = b.Limits.MaxBytes
			tool.MaxLines = b.Limits.MaxLines
			tool.CacheSeconds = b.Limits.CacheSeconds
			tool.MaxTokens = b.Limits.MaxTokens
			tool.RedactFields = slices.Clone(b.Limits.RedactFields)
			tool.SecretRef = meta.SecretRef
			tool.DryRunTool = meta.DryRunTool
			tool.DryRunArgs = maps.Clone(meta.DryRunArgs)
			tool.StatusTool = meta.StatusTool
			tool.ParamLocks = maps.Clone(meta.ParamLocks)
			tool.ContextArgs = maps.Clone(meta.ContextArgs)
			if meta.Canonical.Kind != "" {
				c := meta.Canonical
				tool.Canonical = &c
			}
		}
		if tool.Roles == nil {
			tool.Roles = []string{}
		}
		view.Tools = append(view.Tools, tool)
	}
	if canInspectAll {
		reviewState := map[string]brokercp.ReviewState{}
		if toolReviews != nil {
			if reviews, err := toolReviews.List(ctx, ""); err == nil {
				for _, r := range reviews {
					reviewState[r.Upstream+"\x00"+r.Tool] = r.State
				}
			}
		}
		names := slices.Sorted(maps.Keys(downstreams))
		discovered := make([][]broker.Descriptor, len(names))
		probeCtx, cancel := context.WithTimeout(ctx, registryProbeTimeout)
		defer cancel()
		var wg sync.WaitGroup
		for i, name := range names {
			source := downstreams[name]
			wg.Go(func() {
				if descs, err := source.ListDescriptors(probeCtx); err == nil {
					discovered[i] = descs
				}
			})
		}
		wg.Wait()
		for i, upstream := range names {
			proto := upstreamProtocol(cfg.Upstreams[upstream])
			for _, desc := range discovered[i] {
				key := upstream + "\x00" + desc.Name
				if seen[key] {
					continue
				}
				seen[key] = true
				status := "unexported"
				switch reviewState[key] {
				case brokercp.ReviewPending:
					status = string(brokercp.ReviewPending)
				case brokercp.ReviewRejected:
					status = string(brokercp.ReviewRejected)
				default: // Review states without an active binding keep the default status.
				}
				view.Tools = append(view.Tools, brokercp.RegistryTool{
					Name:        upstream + "." + desc.Name,
					Description: desc.Description,
					Upstream:    upstream,
					Protocol:    proto,
					Roles:       []string{},
					InputSchema: desc.InputSchema,
					Available:   false,
					Status:      status,
				})
			}
		}
	}
	slices.SortFunc(view.Tools, func(a, b brokercp.RegistryTool) int {
		return strings.Compare(a.Name, b.Name)
	})
	return view, nil
}

func upstreamProtocol(u controlplane.Upstream) string {
	if u.Transport == "" {
		return broker.TransportStdio
	}
	return u.Transport
}
