package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/storage/reviews"
)

// Tool review: the gateway discovers the downstream tools its rules match,
// records new or changed descriptors as pending in the approval database,
// and exposes only what an approver accepted. Every replica expands its
// rules from the approved set in the database; a running gateway still
// pauses a tool whose live descriptor drifts from it. The memory store is
// development mode: an in-process
// database whose discoveries are accepted at once.

const (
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
	// approve accepts some discoveries without review (development only):
	// every one with the memory store, read-only tools under dev.autoApproveRead.
	approve Approver
}

// Approver decides whether a newly discovered descriptor is accepted at
// once instead of waiting for review. Nil accepts nothing.
type Approver func(upstream string, d broker.Descriptor) bool

// setupExportLocks opens the review table and expands rules from what is
// already approved, before the first runtime is built.
func (gw *Gateway) setupExportLocks(ctx context.Context, cfg *controlplane.Config) (revision string, err error) {
	gw.exports.approve = DevApprover(cfg)
	switch {
	case len(cfg.Rules) == 0:
	case !cfg.Storage.Durable():
		gw.logger.Warn("development mode (memory storage): downstream tools matched by rules are exposed without review")
	case gw.exports.approve != nil:
		gw.logger.Warn("development mode: read-only tools matched by read rules are exposed without review")
	}
	gw.exports.config.Store(cfg)
	if len(cfg.Rules) == 0 {
		return "", nil
	}
	if gw.exports.approve != nil {
		// Nothing is approved yet in a fresh in-memory database: discover
		// now so the first runtime already serves the rule tools.
		if _, err := gw.DiscoverExports(ctx); err != nil {
			return "", err
		}
	}
	return gw.expandFromStore(ctx, cfg)
}

// expandFromStore turns rules into tools from the approved descriptors and
// returns the approved-set revision it expanded. The caller records it on
// the runtime; published commits it once that runtime is live.
func (gw *Gateway) expandFromStore(ctx context.Context, cfg *controlplane.Config) (string, error) {
	revision, err := gw.ToolReviews.Revision(ctx)
	if err != nil {
		return "", fmt.Errorf("tool review store: %w", err)
	}
	set, err := approvedSet(ctx, gw.ToolReviews)
	if err != nil {
		return "", fmt.Errorf("tool review store: %w", err)
	}
	skipped, err := controlplane.ExpandFromStore(cfg, set)
	if err != nil {
		return "", err
	}
	for _, reason := range skipped {
		gw.logger.Warn("rule tool withheld until reviewed", "reason", reason)
	}
	return revision, nil
}

// watchExports reloads when another replica's decision changed the
// approved set. Discovery is triggered separately by connector events.
// scanTools publishes observations only from connectors in the serving runtime.
func (gw *Gateway) scanTools(
	name string,
	source *connector.MCP,
) func(context.Context, func() ([]broker.Descriptor, error)) error {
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
		_, _, err = gw.ToolReviews.CommitScan(ctx, name, seq, matched, descriptorSignals, bindApprover(gw.exports.approve, name))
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
	if rt.revision != "" {
		gw.exports.revision.Store(rt.revision)
	}
	rules := gw.exports.config.Load().Rules
	gw.goBackground(func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, startupTimeout)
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
	})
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
	return Discover(ctx, *gw.exports.config.Load(), gw.ToolReviews, gw.logger, gw.exports.approve)
}

// Discover first deletes the review records no rule matches any more, then
// connects to every upstream the rules reference and records each matched
// descriptor. Unreachable upstreams are reported and skipped; what they had
// approved stays exposed. approve (development mode) accepts some new
// descriptors at once.
func Discover(
	ctx context.Context,
	cfg controlplane.Config,
	store *reviews.Store,
	logger *slog.Logger,
	approve Approver,
) (Discovery, error) {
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
	rc, rerr := defaultRunnerClient(cfg)
	if rerr == nil && rc != nil {
		defer func() { _ = rc.Close() }()
		status, _ := rc.Status(ctx)
		missing := false
		var workloads []broker.RunnerWorkload
		for _, name := range names {
			u := cfg.Upstreams[name]
			if u.Transport == broker.TransportStdio && u.Container != nil {
				if _, running := status[name]; !running {
					missing = true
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
					Env:          u.Container.Env,
				}
				w.SpecHash = hashWorkloadSpec(w)
				workloads = append(workloads, w)
			}
		}
		if missing && len(workloads) > 0 {
			_ = rc.Reconcile(ctx, 0, workloads)
		}
	}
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
			fetched[i].tools, fetched[i].err = discoverUpstream(ctx, cfg, name, cfg.Upstreams[name], byUpstream[name], rc)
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
		added, approved, err := store.CommitScan(ctx, name, fetched[i].seq, descriptors, descriptorSignals, bindApprover(approve, name))
		if err != nil {
			return out, err
		}
		out.Approved += approved
		out.Pending += added - approved

	}
	return out, nil
}

// ListExports returns recorded descriptors in one state (all when empty),
// each with the exposure rule that matches it in the live configuration.
func (gw *Gateway) ListExports(ctx context.Context, state string) ([]broker.ToolReview, error) {
	if gw.ToolReviews == nil {
		return nil, errors.New("tool review needs rules and an approval store")
	}
	reviews, err := gw.ToolReviews.List(ctx, broker.ReviewState(state))
	if err != nil {
		return nil, err
	}
	AnnotateRules(gw.exports.config.Load().Rules, reviews)
	return reviews, nil
}

// AnnotateRules attaches the matching exposure rule to each review record.
func AnnotateRules(rules []controlplane.Rule, reviews []broker.ToolReview) {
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
func pruneReviews(ctx context.Context, rules []controlplane.Rule, store *reviews.Store) (int, error) {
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
func (gw *Gateway) ApproveExport(ctx context.Context, id string, p broker.Principal, totp string) (broker.ToolReview, error) {
	if gw.ToolReviews == nil {
		return broker.ToolReview{}, errors.New("tool review needs rules and an approval store")
	}
	if _, err := gw.ToolReviews.Get(ctx, id); err != nil {
		return broker.ToolReview{}, err
	}
	result, err := gw.ApproveExports(ctx, []string{id}, p, totp)
	if reason, failed := result.Failed[id]; failed {
		if reason == broker.ErrReviewNotFound.Error() {
			return broker.ToolReview{}, broker.ErrReviewNotFound
		}
		return broker.ToolReview{}, broker.ErrReviewConflict
	}
	if len(result.Approved) == 0 {
		return broker.ToolReview{}, err
	}
	return result.Approved[0], err
}

// ApproveExports approves several descriptors with one TOTP code (a code
// is single-use, so a batch checks it once) and reloads once. Entries that
// are gone or no longer pending are reported in Failed; the rest are
// approved in the order given.
func (gw *Gateway) ApproveExports(
	ctx context.Context,
	ids []string,
	p broker.Principal,
	totp string,
) (broker.ReviewBatch, error) {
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
func (gw *Gateway) RejectExport(ctx context.Context, id string, p broker.Principal) (broker.ToolReview, error) {
	if gw.ToolReviews == nil {
		return broker.ToolReview{}, errors.New("tool review needs rules and an approval store")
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
		return fmt.Errorf("%w: %w", ErrReviewSaved, err)
	}
	return nil
}

// OpenReviews opens the tool review table of cfg's approval database for
// the CLI. The memory store has none: development mode accepts tools on
// discovery inside the gateway.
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

// approvedSet assembles the approved descriptors into the set rules
// expand from.
func approvedSet(ctx context.Context, store *reviews.Store) (*controlplane.ReviewedSet, error) {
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

// ReviewStore is the tool review store the CLI drives through app.
type ReviewStore = reviews.Store

// DevApprover returns the development-mode approver cfg asks for, or nil.
// The memory store accepts every discovery. dev.autoApproveRead accepts a
// descriptor only when it declares readOnlyHint and the rule that exposes it
// grants read access; anything else waits for review as usual.
func DevApprover(cfg *controlplane.Config) Approver {
	if !cfg.Storage.Durable() {
		return func(string, broker.Descriptor) bool { return true }
	}
	if cfg.Dev == nil || !cfg.Dev.AutoApproveRead {
		return nil
	}
	rules := slices.Clone(cfg.Rules)
	return func(upstream string, d broker.Descriptor) bool {
		if readOnly, _ := d.Annotations["readOnlyHint"].(bool); !readOnly {
			return false
		}
		index := controlplane.MatchingRule(rules, upstream, d.Name)
		return index > 0 && rules[index-1].Access == string(broker.AccessRead)
	}
}

func bindApprover(approve Approver, upstream string) func(broker.Descriptor) bool {
	if approve == nil {
		return nil
	}
	return func(d broker.Descriptor) bool { return approve(upstream, d) }
}
