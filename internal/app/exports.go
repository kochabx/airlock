package app

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/storage/reviews"
)

type exportsState struct {
	live        atomic.Pointer[runtime]
	config      atomic.Pointer[controlplane.Config]
	discovering sync.Mutex
	approve     Approver
}

// Approver decides whether a newly discovered descriptor is accepted at
// once instead of waiting for review. Nil accepts nothing.
type Approver = manage.Approver

// Discovery reports one discovery run.
type Discovery = manage.Discovery

// ReviewStore is the tool review store the CLI drives through app.
type ReviewStore = reviews.Store

var approvedSet = manage.ApprovedSet

func discoverDeps() manage.DiscoverDeps {
	return manage.DiscoverDeps{
		NewRunnerClient: defaultRunnerClient,
		NewConnector:    newRunnerAwareMCP,
	}
}

func (gw *Gateway) setupExportLocks(ctx context.Context, cfg *controlplane.Config) (revision string, err error) {
	gw.exports.approve = MemoryApprover(cfg)
	if len(cfg.Rules) > 0 && !cfg.Storage.Durable() {
		gw.logger.Warn("memory storage mode: downstream tools matched by rules are exposed without review")
	}
	gw.exports.config.Store(cfg)
	if len(cfg.Rules) == 0 && !hasHydratableTool(cfg.Tools) {
		return "", nil
	}
	if gw.exports.approve != nil {
		if _, err := gw.DiscoverExports(ctx); err != nil {
			return "", err
		}
	}
	return gw.expandFromStore(ctx, cfg)
}

func hasHydratableTool(tools []controlplane.Tool) bool {
	for _, t := range tools {
		if t.InputSchema == nil || t.Description == "" {
			return true
		}
	}
	return false
}

func (gw *Gateway) expandFromStore(ctx context.Context, cfg *controlplane.Config) (string, error) {
	return manage.ExpandFromStore(ctx, gw.ToolReviews, cfg, gw.logger)
}

func (gw *Gateway) scanTools(
	name string,
	source *connector.MCP,
) func(context.Context, func() ([]broker.Descriptor, error)) error {
	return func(ctx context.Context, read func() ([]broker.Descriptor, error)) error {
		rt := gw.exports.live.Load()
		if rt == nil || rt.downstreams[name] != source {
			_, err := read()
			return err
		}
		cfg := rt.config
		if cfg == nil {
			cfg = gw.exports.config.Load()
		}
		rules := rulesByUpstream(cfg.Rules)[name]
		if len(rules) == 0 {
			_, err := read()
			return err
		}
		seq, err := gw.ToolReviews.BeginScan(ctx, name)
		if err != nil {
			return err
		}
		tools, err := read()
		if err != nil {
			return err
		}
		matched := slices.DeleteFunc(tools, func(d broker.Descriptor) bool {
			return !slices.ContainsFunc(rules, func(r controlplane.Rule) bool { return r.Matches(d.Name) })
		})
		gw.exports.discovering.Lock()
		defer gw.exports.discovering.Unlock()
		if gw.exports.live.Load() != rt {
			return nil
		}
		_, _, err = gw.ToolReviews.CommitScan(ctx, name, seq, matched, manage.DescriptorSignals, manage.BindApprover(gw.exports.approve, name))
		return err
	}
}

func (gw *Gateway) published(rt *runtime) {
	if gw.ToolReviews == nil {
		return
	}
	if rt.config != nil {
		gw.exports.config.Store(rt.config)
	}
	gw.exports.live.Store(rt)
	rules := gw.exports.config.Load().Rules
	gw.goBackground(func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, startupTimeout)
		defer cancel()
		gw.exports.discovering.Lock()
		defer gw.exports.discovering.Unlock()
		if gw.exports.live.Load() != rt {
			return
		}
		if removed, err := manage.PruneReviews(ctx, rules, gw.ToolReviews); err != nil {
			gw.logger.Warn("tool review prune failed", "error", err)
		} else if removed > 0 {
			gw.logger.Info("removed review records no rule matches", "count", removed)
		}
	})
	for _, source := range rt.downstreams {
		if source.Discover != nil {
			source.Rescan()
		}
	}
}

func (gw *Gateway) DiscoverExports(ctx context.Context) (Discovery, error) {
	if gw.ToolReviews == nil {
		return Discovery{}, errors.New("tool review needs rules and an approval store")
	}
	gw.exports.discovering.Lock()
	defer gw.exports.discovering.Unlock()
	return Discover(ctx, *gw.exports.config.Load(), gw.ToolReviews, gw.logger, gw.exports.approve)
}

func Discover(
	ctx context.Context,
	cfg controlplane.Config,
	store brokercp.ReviewStore,
	logger *slog.Logger,
	approve Approver,
) (Discovery, error) {
	return manage.Discover(ctx, cfg, store, logger, approve, discoverDeps())
}

func (gw *Gateway) ListExports(ctx context.Context, state string) ([]brokercp.ToolReview, error) {
	return gw.exportsSvc.List(ctx, state)
}

func AnnotateRules(rules []controlplane.Rule, reviews []brokercp.ToolReview) {
	manage.AnnotateRules(rules, reviews)
}

func (gw *Gateway) ApproveExport(ctx context.Context, id string, p broker.Principal, totp string) (brokercp.ToolReview, error) {
	return gw.exportsSvc.Approve(ctx, id, p, totp)
}

func (gw *Gateway) ApproveExports(ctx context.Context, ids []string, p broker.Principal, totp string) (brokercp.ReviewBatch, error) {
	return gw.exportsSvc.ApproveBatch(ctx, ids, p, totp)
}

func (gw *Gateway) RejectExport(ctx context.Context, id string, p broker.Principal) (brokercp.ToolReview, error) {
	return gw.exportsSvc.Reject(ctx, id, p)
}

func OpenReviews(ctx context.Context, cfg controlplane.Config) (*reviews.Store, func() error, error) {
	if !cfg.Storage.Durable() {
		return nil, nil, errors.New("memory storage keeps no tool reviews (development mode exposes rule tools without review)")
	}
	db, err := OpenDB(ctx, cfg.Storage)
	if err != nil {
		return nil, nil, err
	}
	store, err := reviews.Open(ctx, db)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return store, db.Close, nil
}

func MemoryApprover(cfg *controlplane.Config) Approver {
	return manage.MemoryApprover(cfg)
}
