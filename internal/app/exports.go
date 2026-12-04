package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"airlock/internal/approval"
	"airlock/internal/broker"
	"airlock/internal/connector"
	"airlock/internal/controlplane"
	"airlock/internal/exports"
)

// Tool review: the gateway discovers the downstream tools its rules match,
// records new or changed descriptors as pending in the approval database,
// and exposes only what an approver accepted. Every replica expands its
// rules from the approved set in the database; a running gateway still
// pauses a tool whose live descriptor drifts from it. The memory store is
// development mode: an in-process
// database whose discoveries are accepted at once.

const (
	// exportsPoll is how often a replica checks whether another replica
	// changed the approved set.
	exportsPoll = 15 * time.Second
	// discoverParallel bounds how many upstreams one discovery run fetches
	// at once.
	discoverParallel = 8
)

type exportsState struct {
	live atomic.Pointer[runtime]
	// config is the latest loaded configuration (rules and upstreams).
	config atomic.Pointer[controlplane.Config]
	// revision is the approved-set revision the live runtime expanded.
	revision atomic.Value
	// discovering serialises discovery runs on this replica.
	discovering sync.Mutex
	// autoApprove accepts every discovery (memory store, development only).
	autoApprove bool
}

// setupExportLocks opens the review table and expands rules from what is
// already approved, before the first runtime is built.
func (gw *Gateway) setupExportLocks(ctx context.Context, cfg *controlplane.Config) error {
	var db *sql.DB
	dialect := approval.DriverSQLite
	if cfg.Approval.Store == controlplane.StoreMemory || cfg.Approval.Store == "" {
		if len(cfg.Rules) == 0 {
			gw.exports.config.Store(cfg)
			return nil
		}
		var err error
		if db, err = sql.Open(approval.DriverSQLite, ":memory:"); err != nil {
			return err
		}
		db.SetMaxOpenConns(1) // one connection keeps the one in-memory database
		gw.closers = append(gw.closers, db)
		gw.exports.autoApprove = true
		gw.logger.Warn("development mode (memory store): downstream tools matched by rules are exposed without review")
	} else {
		s, err := gw.openSQL(ctx)
		if err != nil {
			return err
		}
		db, dialect = s.DB(), s.Dialect()
	}
	var err error
	if gw.ToolReviews, err = exports.OpenReviews(ctx, db, dialect); err != nil {
		return fmt.Errorf("tool review store: %w", err)
	}
	gw.exports.config.Store(cfg)
	if len(cfg.Rules) == 0 {
		return nil
	}
	if gw.exports.autoApprove {
		// Nothing is approved yet in a fresh in-memory database: discover
		// now so the first runtime already serves the rule tools.
		if _, err := gw.DiscoverExports(ctx); err != nil {
			return err
		}
	}
	return gw.expandFromStore(ctx, cfg)
}

// expandFromStore turns rules into tools from the approved descriptors.
func (gw *Gateway) expandFromStore(ctx context.Context, cfg *controlplane.Config) error {
	revision, err := gw.ToolReviews.Revision(ctx)
	if err != nil {
		return fmt.Errorf("tool review store: %w", err)
	}
	set, err := approvedSet(ctx, gw.ToolReviews)
	if err != nil {
		return fmt.Errorf("tool review store: %w", err)
	}
	skipped, err := controlplane.ExpandFromStore(cfg, set)
	if err != nil {
		return err
	}
	for _, reason := range skipped {
		gw.logger.Warn("rule tool withheld until reviewed", "reason", reason)
	}
	gw.exports.revision.Store(revision)
	return nil
}

// watchExports reloads when another replica's decision changed the
// approved set. Discovery is triggered separately by connector events.
func (gw *Gateway) watchExports(ctx context.Context) {
	poll := time.NewTicker(exportsPoll)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			revision, err := gw.ToolReviews.Revision(ctx)
			if err != nil || revision == gw.exports.revision.Load() {
				continue
			}
			if _, err := gw.Plane.Reload(ctx); err != nil {
				gw.logger.Warn("reload after tool review change failed", "error", err)
				gw.exports.revision.Store("") // retry on the next poll
			}
		}
	}
}

// scanTools publishes observations only from connectors in the serving runtime.
func (gw *Gateway) scanTools(name string, source *connector.MCP) func(context.Context, func() ([]broker.Descriptor, error)) error {
	return func(ctx context.Context, read func() ([]broker.Descriptor, error)) error {
		rt := gw.exports.live.Load()
		if rt == nil || rt.downstreams[name] != source {
			_, err := read() // Draining sessions still enforce their own pins.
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
		_, err = gw.ToolReviews.CommitScan(ctx, name, seq, matched, descriptorSignals, gw.exports.autoApprove)
		return err
	}
}

// published runs once a runtime is live. Tool review follows the
// configuration actually serving: records no live rule matches are
// deleted, and every connector reports its tools again for the live rules.
func (gw *Gateway) published(rt *runtime) {
	if gw.ToolReviews == nil {
		return
	}
	if rt.config != nil {
		gw.exports.config.Store(rt.config)
	}
	gw.exports.live.Store(rt)
	rules := gw.exports.config.Load().Rules
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), startupTimeout)
		defer cancel()
		gw.exports.discovering.Lock()
		defer gw.exports.discovering.Unlock()
		if gw.exports.live.Load() != rt {
			return
		}
		if removed, err := pruneReviews(ctx, rules, gw.ToolReviews); err != nil {
			gw.logger.Warn("tool review prune failed", "error", err)
		} else if removed > 0 {
			gw.logger.Info("removed review records no rule matches", "count", removed)
		}
	}()
	for _, source := range rt.downstreams {
		if source.Discover != nil {
			source.Rescan()
		}
	}
}

// Discovery reports one discovery run.
type Discovery struct {
	// Pending counts descriptors that now wait for review because of this run.
	Pending int `json:"pending"`
	// Approved counts descriptors accepted at once (development mode).
	Approved int `json:"approved"`
	// Pruned counts records deleted because no exposure rule matches them.
	Pruned int `json:"pruned"`
	// Failed maps unreachable upstreams to their error.
	Failed map[string]string `json:"failed"`
}

// DiscoverExports runs Discover against this gateway's latest
// configuration, one run at a time per replica.
func (gw *Gateway) DiscoverExports(ctx context.Context) (Discovery, error) {
	if gw.ToolReviews == nil {
		return Discovery{}, errors.New("tool review needs rules and an approval store")
	}
	gw.exports.discovering.Lock()
	defer gw.exports.discovering.Unlock()
	return Discover(ctx, *gw.exports.config.Load(), gw.ToolReviews, gw.logger, gw.exports.autoApprove)
}

// Discover first deletes the review records no rule matches any more, then
// connects to every upstream the rules reference and records each matched
// descriptor. Unreachable upstreams are reported and skipped; what they had
// approved stays exposed. autoApprove (development mode) accepts new
// descriptors at once.
func Discover(ctx context.Context, cfg controlplane.Config, store *exports.ReviewStore, logger *slog.Logger, autoApprove bool) (Discovery, error) {
	out := Discovery{Failed: map[string]string{}}
	pruned, err := pruneReviews(ctx, cfg.Rules, store)
	if err != nil {
		return out, err
	}
	if out.Pruned = pruned; pruned > 0 {
		logger.Info("tool discovery: removed review records no rule matches", "count", pruned)
	}
	byUpstream := rulesByUpstream(cfg.Rules)
	names := slices.Sorted(maps.Keys(byUpstream))
	// Upstreams are fetched in parallel, so one slow or unreachable upstream
	// does not hold up the rest; records are written in a stable order.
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
			fetched[i].tools, fetched[i].err = discoverUpstream(ctx, cfg.Upstreams[name], byUpstream[name])
		})
	}
	group.Wait()
	for i, name := range names {
		tools, err := fetched[i].tools, fetched[i].err
		if err != nil {
			out.Failed[name] = err.Error()
			logger.Warn("tool discovery: upstream unreachable", "upstream", name, "error", err)
			continue
		}
		var descriptors []broker.Descriptor
		for _, tool := range tools {
			descriptors = append(descriptors, tool.Descriptor())
		}
		count, err := store.CommitScan(ctx, name, fetched[i].seq, descriptors, descriptorSignals, autoApprove)
		if err != nil {
			return out, err
		}
		if autoApprove {
			out.Approved += count
		} else {
			out.Pending += count
		}

	}
	return out, nil
}

// ListExports returns recorded descriptors in one state (all when empty),
// each with the exposure rule that matches it in the live configuration.
func (gw *Gateway) ListExports(ctx context.Context, state string) ([]exports.Review, error) {
	if gw.ToolReviews == nil {
		return nil, errors.New("tool review needs rules and an approval store")
	}
	reviews, err := gw.ToolReviews.List(ctx, exports.ReviewState(state))
	if err != nil {
		return nil, err
	}
	AnnotateRules(gw.exports.config.Load().Rules, reviews)
	return reviews, nil
}

// AnnotateRules attaches the matching exposure rule to each review record.
func AnnotateRules(rules []controlplane.Rule, reviews []exports.Review) {
	for i, r := range reviews {
		index := controlplane.MatchingRule(rules, r.Upstream, r.Tool)
		if index == 0 {
			continue
		}
		rule := rules[index-1]
		reviews[i].Rule = &broker.ReviewRule{
			Index: index, Name: rule.Name, Access: rule.Access, Approval: rule.Approval,
			Exposed: rule.ExposedName(r.Tool),
		}
	}
}

// pruneReviews deletes the review records no exposure rule matches any more.
// They are never exposed, so nothing reloads; if a rule matches the tool
// again, its descriptor is recorded anew and waits for review.
func pruneReviews(ctx context.Context, rules []controlplane.Rule, store *exports.ReviewStore) (int, error) {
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

// ApproveExport exposes a pending descriptor after checking the reviewer's
// TOTP, then reloads so the tool is served at once.
func (gw *Gateway) ApproveExport(ctx context.Context, id string, p broker.Principal, totp string) (exports.Review, error) {
	if gw.ToolReviews == nil {
		return exports.Review{}, errors.New("tool review needs rules and an approval store")
	}
	if _, err := gw.ToolReviews.Get(ctx, id); err != nil {
		return exports.Review{}, err
	}
	result, err := gw.ApproveExports(ctx, []string{id}, p, totp)
	if reason, failed := result.Failed[id]; failed {
		if reason == broker.ErrReviewNotFound.Error() {
			return exports.Review{}, broker.ErrReviewNotFound
		}
		return exports.Review{}, broker.ErrReviewConflict
	}
	if len(result.Approved) == 0 {
		return exports.Review{}, err
	}
	return result.Approved[0], err
}

// ApproveExports approves several descriptors with one TOTP code (a code
// is single-use, so a batch checks it once) and reloads once. Entries that
// are gone or no longer pending are reported in Failed; the rest are
// approved in the order given.
func (gw *Gateway) ApproveExports(ctx context.Context, ids []string, p broker.Principal, totp string) (broker.ReviewBatch, error) {
	out := broker.ReviewBatch{Approved: []broker.ToolReview{}, Failed: map[string]string{}}
	if gw.ToolReviews == nil {
		return out, errors.New("tool review needs rules and an approval store")
	}
	if gw.TOTP == nil {
		return out, broker.ErrTOTPInvalid
	}
	if err := gw.TOTP.Verify(ctx, p.Subject, totp); err != nil {
		return out, err
	}
	for _, id := range ids {
		entry, err := gw.ToolReviews.Approve(ctx, id, p.Subject)
		switch {
		case errors.Is(err, broker.ErrReviewNotFound), errors.Is(err, broker.ErrReviewConflict):
			out.Failed[id] = err.Error()
		case err != nil:
			// Stored decisions stay; make them live before reporting.
			return out, errors.Join(err, gw.reloadExports(ctx))
		default:
			out.Approved = append(out.Approved, entry)
		}
	}
	if len(out.Approved) == 0 {
		return out, nil
	}
	return out, gw.reloadExports(ctx)
}

// RejectExport withholds a pending descriptor or withdraws an approved one.
func (gw *Gateway) RejectExport(ctx context.Context, id string, p broker.Principal) (exports.Review, error) {
	if gw.ToolReviews == nil {
		return exports.Review{}, errors.New("tool review needs rules and an approval store")
	}
	entry, err := gw.ToolReviews.Reject(ctx, id, p.Subject)
	if err != nil {
		return entry, err
	}
	return entry, gw.reloadExports(ctx)
}

// ErrReviewSaved means a decision was stored but the runtime did not reload;
// other replicas and the next reload still pick it up.
var ErrReviewSaved = broker.ErrReviewSaved

func (gw *Gateway) reloadExports(ctx context.Context) error {
	if _, err := gw.Plane.Reload(ctx); err != nil {
		gw.logger.Warn("reload after tool review failed", "error", err)
		gw.exports.revision.Store("") // the poll retries
		return fmt.Errorf("%w: %v", ErrReviewSaved, err)
	}
	return nil
}

// OpenReviews opens the tool review table of cfg's approval database for
// the CLI. The memory store has none: development mode accepts tools on
// discovery inside the gateway.
func OpenReviews(ctx context.Context, cfg controlplane.Config) (*exports.ReviewStore, func() error, error) {
	if cfg.Approval.Store == controlplane.StoreMemory || cfg.Approval.Store == "" {
		return nil, nil, errors.New("the memory store keeps no tool reviews (development mode exposes rule tools without review)")
	}
	gw := &Gateway{cfg: cfg}
	s, err := gw.openSQL(ctx)
	if err != nil {
		return nil, nil, err
	}
	store, err := exports.OpenReviews(ctx, s.DB(), s.Dialect())
	if err != nil {
		s.Close()
		return nil, nil, err
	}
	return store, s.Close, nil
}

// approvedSet assembles the approved descriptors into the set rules
// expand from.
func approvedSet(ctx context.Context, store *exports.ReviewStore) (*controlplane.ReviewedSet, error) {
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
