package manage

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/egress"
)

const (
	discoverParallel = 8
	startupTimeout   = 15 * time.Second
)

// Approver decides whether a newly discovered descriptor is accepted at
// once instead of waiting for review. Nil accepts nothing.
type Approver func(upstream string, d broker.Descriptor) bool

// Discovery reports one discovery run.
type Discovery struct {
	Pending  int               `json:"pending"`
	Approved int               `json:"approved"`
	Pruned   int               `json:"pruned"`
	Failed   map[string]string `json:"failed"`
}

// DiscoverDeps supplies connector/runner factories for Discover.
type DiscoverDeps struct {
	NewRunnerClient func(controlplane.Config) (brokercp.RunnerClient, error)
	NewConnector    func(cfg controlplane.Config, name string, settings controlplane.Upstream, rc brokercp.RunnerClient) *connector.MCP
}

// Discover first deletes the review records no rule matches any more, then
// connects to every upstream the rules reference and records each matched
// descriptor.
func Discover(
	ctx context.Context,
	cfg controlplane.Config,
	store brokercp.ReviewStore,
	logger *slog.Logger,
	approve Approver,
	deps DiscoverDeps,
) (Discovery, error) {
	out := Discovery{Failed: map[string]string{}}
	pruned, err := PruneReviews(ctx, cfg.Rules, store)
	if err != nil {
		return out, err
	}
	if out.Pruned = pruned; pruned > 0 && logger != nil {
		logger.Info("tool discovery: removed review records no rule matches", "count", pruned)
	}
	byUpstream := RulesByUpstream(cfg.Rules)
	names := slices.Sorted(maps.Keys(byUpstream))
	var rc brokercp.RunnerClient
	if deps.NewRunnerClient != nil {
		var rerr error
		rc, rerr = deps.NewRunnerClient(cfg)
		if rerr == nil && rc != nil {
			defer func() { _ = rc.Close() }()
			status, _ := rc.Status(ctx)
			missing := false
			var workloads []brokercp.RunnerWorkload
			for _, name := range names {
				u := cfg.Upstreams[name]
				if u.Transport == broker.TransportStdio && u.Container != nil {
					if _, running := status[name]; !running {
						missing = true
					}
					w := brokercp.RunnerWorkload{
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
						Env:          u.Container.Env,
					}
					w.SpecHash = HashWorkloadSpec(w)
					workloads = append(workloads, w)
				}
			}
			if missing && len(workloads) > 0 {
				_ = rc.Reconcile(ctx, 0, workloads)
			}
		}
	}
	fetched := make([]struct {
		seq   int64
		tools []controlplane.ReviewedTool
		err   error
	}, len(names))
	var group sync.WaitGroup
	slots := make(chan struct{}, discoverParallel)
	for i, name := range names {
		group.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			fetched[i].seq, fetched[i].err = store.BeginScan(ctx, name)
			if fetched[i].err != nil {
				return
			}
			fetched[i].tools, fetched[i].err = DiscoverUpstream(ctx, cfg, name, cfg.Upstreams[name], byUpstream[name], rc, deps)
		})
	}
	group.Wait()
	for i, name := range names {
		tools, err := fetched[i].tools, fetched[i].err
		if err != nil {
			out.Failed[name] = err.Error()
			if logger != nil {
				logger.Warn("tool discovery: upstream unreachable", "upstream", name, "error", err)
			}
			continue
		}
		var descriptors []broker.Descriptor
		for _, tool := range tools {
			descriptors = append(descriptors, tool.Descriptor())
		}
		added, approved, err := store.CommitScan(ctx, name, fetched[i].seq, descriptors, DescriptorSignals, BindApprover(approve, name))
		if err != nil {
			return out, err
		}
		out.Approved += approved
		out.Pending += added - approved
	}
	return out, nil
}

// DiscoverUpstream starts a short-lived connection to one downstream and
// returns the fingerprinted descriptors its rules match.
func DiscoverUpstream(
	ctx context.Context,
	cfg controlplane.Config,
	name string,
	settings controlplane.Upstream,
	rules []controlplane.Rule,
	rc brokercp.RunnerClient,
	deps DiscoverDeps,
) ([]controlplane.ReviewedTool, error) {
	if settings.Transport == broker.TransportStdio && settings.Container != nil && rc == nil && deps.NewRunnerClient != nil {
		if c, rerr := deps.NewRunnerClient(cfg); rerr == nil && c != nil {
			rc = c
			defer func() { _ = rc.Close() }()
		}
	}
	source := deps.NewConnector(cfg, name, settings, rc)
	start, cancel := context.WithTimeout(ctx, startupTimeout)
	descriptors, err := func() ([]broker.Descriptor, error) {
		if err := source.Start(start); err != nil {
			return nil, err
		}
		return source.Descriptors(start)
	}()
	cancel()
	_ = source.Stop()
	if err != nil {
		return nil, err
	}
	var tools []controlplane.ReviewedTool
	for _, d := range descriptors {
		if !slices.ContainsFunc(rules, func(r controlplane.Rule) bool { return r.Matches(d.Name) }) {
			continue
		}
		sum, err := broker.Fingerprint(d)
		if err != nil {
			return nil, err
		}
		tools = append(tools, controlplane.ReviewedTool{
			Name:         d.Name,
			Description:  d.Description,
			Annotations:  d.Annotations,
			InputSchema:  d.InputSchema,
			OutputSchema: d.OutputSchema,
			SHA256:       sum,
		})
	}
	return tools, nil
}

// RulesByUpstream groups exposure rules by every upstream they target.
func RulesByUpstream(rules []controlplane.Rule) map[string][]controlplane.Rule {
	out := map[string][]controlplane.Rule{}
	for _, r := range rules {
		for _, server := range r.Upstreams() {
			out[server] = append(out[server], r)
		}
	}
	return out
}

// PruneReviews deletes review records no exposure rule matches any more.
func PruneReviews(ctx context.Context, rules []controlplane.Rule, store brokercp.ReviewStore) (int, error) {
	all, err := store.List(ctx, "")
	if err != nil {
		return 0, err
	}
	var stale []string
	for _, r := range all {
		if controlplane.MatchingRule(rules, r.Upstream, r.Tool) == 0 {
			stale = append(stale, r.ID)
		}
	}
	return store.Delete(ctx, stale)
}

// ApprovedSet assembles approved descriptors into the set rules expand from.
func ApprovedSet(ctx context.Context, store brokercp.ReviewStore) (*controlplane.ReviewedSet, error) {
	approved, err := store.Approved(ctx)
	if err != nil {
		return nil, err
	}
	set := &controlplane.ReviewedSet{Upstreams: map[string]controlplane.ReviewedUpstream{}}
	for _, r := range approved {
		d := r.Descriptor
		u := set.Upstreams[r.Upstream]
		u.Tools = append(u.Tools, controlplane.ReviewedTool{
			Name: d.Name, Description: d.Description, Annotations: d.Annotations,
			InputSchema: d.InputSchema, OutputSchema: d.OutputSchema, SHA256: r.SHA256,
		})
		set.Upstreams[r.Upstream] = u
	}
	return set, nil
}

// ExpandFromStore turns rules into tools from approved descriptors and returns
// the approved-set revision it expanded.
func ExpandFromStore(ctx context.Context, store brokercp.ReviewStore, cfg *controlplane.Config, logger *slog.Logger) (string, error) {
	revision, err := store.Revision(ctx)
	if err != nil {
		return "", fmt.Errorf("tool review store: %w", err)
	}
	set, err := ApprovedSet(ctx, store)
	if err != nil {
		return "", fmt.Errorf("tool review store: %w", err)
	}
	skipped, err := controlplane.ExpandFromStore(cfg, set)
	if err != nil {
		return "", err
	}
	if logger != nil {
		for _, reason := range skipped {
			logger.Warn("rule tool withheld until reviewed", "reason", reason)
		}
	}
	return revision, nil
}

// MemoryApprover returns an auto-approver when storage is in-memory only, or nil.
func MemoryApprover(cfg *controlplane.Config) Approver {
	if !cfg.Storage.Durable() {
		return func(string, broker.Descriptor) bool { return true }
	}
	return nil
}

// BindApprover binds an Approver to a specific upstream name.
func BindApprover(approve Approver, upstream string) func(broker.Descriptor) bool {
	if approve == nil {
		return nil
	}
	return func(d broker.Descriptor) bool { return approve(upstream, d) }
}

// DescriptorSignals runs prompt-injection detection across a descriptor's text.
func DescriptorSignals(d broker.Descriptor) []string {
	texts := []string{d.Description}
	for _, v := range []any{d.Annotations, d.InputSchema, d.OutputSchema} {
		texts = collectStrings(v, texts)
	}
	return egress.DetectInjection(strings.Join(texts, "\n"))
}

func collectStrings(v any, out []string) []string {
	switch v := v.(type) {
	case string:
		out = append(out, v)
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			out = collectStrings(v[k], out)
		}
	case []any:
		for _, e := range v {
			out = collectStrings(e, out)
		}
	}
	return out
}
