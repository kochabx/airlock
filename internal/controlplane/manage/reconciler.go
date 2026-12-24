package manage

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
)

const (
	syncDebounce         = 100 * time.Millisecond
	syncTimeout          = 60 * time.Second
	revisionPollInterval = 15 * time.Second
	replicaTTL           = 45 * time.Second
	reportTimeout        = 5 * time.Second
)

// SyncBackoff defines retry delays for failed sync attempts.
var SyncBackoff = [...]time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second}

// SyncAttempt represents a coalesced sync cycle that callers can wait on.
type SyncAttempt struct {
	done    chan struct{}
	version string
	err     error
}

// Done returns a channel closed when the sync attempt finishes.
func (a *SyncAttempt) Done() <-chan struct{} { return a.done }

// Err returns the error from the completed sync attempt.
func (a *SyncAttempt) Err() error { return a.err }

// ReconcilerDeps wires the gateway's runtime reload, revision checks, and
// sync status store into Reconciler.
type ReconcilerDeps struct {
	Current          func() (version string, applied brokercp.RevisionVector)
	Sync             func(ctx context.Context) (version string, applied brokercp.RevisionVector, err error)
	DesiredRevisions func(ctx context.Context) (brokercp.RevisionVector, error)
	SyncStore        brokercp.SyncStatusStore
	HasPendingRelay  bool
	PublishSync      func()
	NotifyPending    func(kind brokercp.PendingKind)
	SanitizeError    func(string) string
	Logger           *slog.Logger
}

// Reconciler debounces control-plane mutations, applies configuration syncs,
// and reports per-replica sync state.
type Reconciler struct {
	deps    ReconcilerDeps
	mu      sync.Mutex
	status  brokercp.ReplicaSyncStatus
	target  brokercp.RevisionVector
	epoch   uint64
	latest  *SyncAttempt
	pending *SyncAttempt
	reason  string
	sources controlplane.SyncSourceSet
	wake    chan struct{}
	report  chan struct{}
	check   chan struct{}
}

// NewReconciler creates a Reconciler initialized with the current snapshot.
func NewReconciler(deps ReconcilerDeps) *Reconciler {
	host := os.Getenv("POD_NAME")
	if host == "" {
		host = os.Getenv("HOSTNAME")
	}
	if host == "" {
		host = "airlock"
	}
	version, applied := deps.Current()
	r := &Reconciler{
		deps: deps,
		status: brokercp.ReplicaSyncStatus{
			ReplicaID:        host + "-" + uuid.NewV4().String()[:12],
			State:            brokercp.SyncSynced,
			ConfigVersion:    version,
			AppliedRevisions: applied,
			UpdatedAt:        time.Now().UTC(),
		},
		target: applied,
		wake:   make(chan struct{}, 1),
		report: make(chan struct{}, 1),
		check:  make(chan struct{}, 1),
	}
	wakeSignal(r.report)
	wakeSignal(r.check)
	return r
}

func wakeSignal(ch chan struct{}) {
	if ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

// TriggerRevisionCheck wakes the revision watcher immediately.
func (r *Reconciler) TriggerRevisionCheck() {
	wakeSignal(r.check)
}

// RequestSync groups writes that have not yet begun into one attempt. Its
// completion can be observed even if a later attempt starts before a waiter runs.
func (r *Reconciler) RequestSync(reason string, kinds ...brokercp.PendingKind) *SyncAttempt {
	r.mu.Lock()
	attempt := r.enqueue(reason)
	r.mu.Unlock()
	if r.deps.NotifyPending != nil {
		for _, kind := range kinds {
			r.deps.NotifyPending(kind)
		}
	}
	return attempt
}

func (r *Reconciler) enqueue(reason string) *SyncAttempt {
	if r.pending == nil {
		r.pending = &SyncAttempt{done: make(chan struct{})}
	}
	r.latest = r.pending
	r.reason = reason
	r.sources |= controlplane.SourceSet(reason)
	if r.status.State != brokercp.SyncRunning {
		r.status.State = brokercp.SyncPending
		r.status.Reason = reason
		r.status.LastError = ""
		r.status.UpdatedAt = time.Now().UTC()
		wakeSignal(r.report)
	}
	wakeSignal(r.wake)
	return r.latest
}

// WaitSync waits for the first attempt covering requests queued before this call.
func (r *Reconciler) WaitSync(ctx context.Context, shutdown <-chan struct{}) error {
	r.mu.Lock()
	attempt := r.latest
	r.mu.Unlock()
	if attempt == nil {
		return nil
	}
	_, err := r.WaitAttempt(ctx, shutdown, attempt)
	return err
}

// WaitAttempt waits for a specific SyncAttempt to finish and returns its config version.
func (r *Reconciler) WaitAttempt(ctx context.Context, shutdown <-chan struct{}, attempt *SyncAttempt) (string, error) {
	if attempt == nil {
		return "", nil
	}
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-shutdown:
		return "", context.Canceled
	case <-attempt.done:
		return attempt.version, attempt.err
	}
}

// Run processes queued sync requests until ctx is cancelled.
func (r *Reconciler) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.wake:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(syncDebounce):
		}
		retries := 0
		var sources controlplane.SyncSourceSet
		for ctx.Err() == nil {
			r.mu.Lock()
			attempt := r.pending
			r.pending = nil
			select {
			case <-r.wake:
			default:
			}
			now := time.Now().UTC()
			r.status.State = brokercp.SyncRunning
			r.status.StartedAt = &now
			r.status.FinishedAt = nil
			r.status.UpdatedAt = now
			r.status.LastError = ""
			r.status.Reason = r.reason
			if r.sources != 0 {
				sources, r.sources = r.sources, 0
			}
			r.mu.Unlock()
			wakeSignal(r.report)

			version, applied, epoch, err := r.syncOnce(controlplane.WithSyncSources(ctx, sources))

			r.mu.Lock()
			finishedAt := time.Now().UTC()
			r.status.FinishedAt = &finishedAt
			r.status.UpdatedAt = finishedAt
			if err != nil {
				r.status.State = brokercp.SyncFailed
				msg := err.Error()
				if r.deps.SanitizeError != nil {
					msg = r.deps.SanitizeError(msg)
				}
				r.status.LastError = msg
			} else {
				r.status.State = brokercp.SyncSynced
				r.status.ConfigVersion = version
				r.status.AppliedRevisions = applied
				r.status.AppliedEpoch = epoch
			}
			dirty := r.pending != nil
			if dirty {
				r.status.State = brokercp.SyncPending
				r.status.Reason = r.reason
				r.status.LastError = ""
			}
			if attempt != nil {
				attempt.version, attempt.err = r.status.ConfigVersion, err
				close(attempt.done)
			}
			r.mu.Unlock()
			wakeSignal(r.report)

			if dirty {
				retries = 0
				continue
			}
			if err == nil || requiresRestart(err) {
				break
			}
			if r.deps.Logger != nil {
				r.deps.Logger.Warn("configuration sync failed", "error", err)
			}
			delay := SyncBackoff[min(retries, len(SyncBackoff)-1)]
			retries++
			select {
			case <-ctx.Done():
				return
			case <-r.wake:
				retries = 0
			case <-time.After(delay):
			}
		}
	}
}

func (r *Reconciler) syncOnce(ctx context.Context) (string, brokercp.RevisionVector, uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, syncTimeout)
	defer cancel()
	target, err := r.deps.DesiredRevisions(ctx)
	if err != nil {
		return "", brokercp.RevisionVector{}, 0, err
	}
	epoch, epochErr := r.currentSyncEpoch(ctx)
	r.mu.Lock()
	r.target = target
	if epochErr == nil {
		r.epoch = epoch
	} else {
		epoch = r.status.AppliedEpoch
	}
	refreshBundle := epoch > r.status.AppliedEpoch || controlplane.SyncSources(ctx)&controlplane.SyncAdmin != 0
	r.mu.Unlock()
	if refreshBundle {
		ctx = controlplane.WithBundleRefresh(ctx)
	}

	version, applied, err := r.deps.Sync(ctx)
	return version, applied, epoch, err
}

func (r *Reconciler) currentSyncEpoch(ctx context.Context) (uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, reportTimeout)
	defer cancel()
	epoch, err := r.deps.SyncStore.CurrentEpoch(ctx)
	if err != nil && ctx.Err() != context.Canceled && r.deps.Logger != nil {
		r.deps.Logger.Warn("read sync epoch failed", "error", err)
	}
	return epoch, err
}

// WatchRevisions coalesces Redis hints into revision checks and also detects
// changes when a replica misses a notification.
func (r *Reconciler) WatchRevisions(ctx context.Context) {
	tick := time.NewTicker(revisionPollInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.check:
		case <-tick.C:
		}
		r.syncRevisions(ctx)
	}
}

func (r *Reconciler) syncRevisions(ctx context.Context) {
	rev, revErr := r.deps.DesiredRevisions(ctx)
	epoch, epochErr := r.currentSyncEpoch(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending != nil {
		return
	}
	applied, appliedEpoch := r.status.AppliedRevisions, r.status.AppliedEpoch
	if r.status.State == brokercp.SyncRunning || r.status.State == brokercp.SyncFailed {
		applied, appliedEpoch = r.target, r.epoch
	}
	if (revErr == nil && !maps.Equal(rev, applied)) || (epochErr == nil && epoch > appliedEpoch) {
		r.enqueue("revision")
	}
}

// ReportStatus periodically publishes this replica's sync status to the shared store.
func (r *Reconciler) ReportStatus(ctx context.Context) {
	tick := time.NewTicker(revisionPollInterval)
	defer tick.Stop()
	for {
		changed := false
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-r.report:
			changed = true
			if r.deps.PublishSync != nil {
				r.deps.PublishSync()
			}
		}
		r.mu.Lock()
		st := r.status
		r.mu.Unlock()
		reportCtx, cancel := context.WithTimeout(ctx, reportTimeout)
		err := r.deps.SyncStore.Report(reportCtx, st, replicaTTL)
		cancel()
		if err != nil && ctx.Err() == nil && r.deps.Logger != nil {
			r.deps.Logger.Warn("report replica sync status failed", "error", err)
		}
		if changed && r.deps.HasPendingRelay && r.deps.NotifyPending != nil {
			r.deps.NotifyPending(brokercp.PendingSync)
		}
	}
}

// RemoveStatus removes this replica's status entry on graceful shutdown.
func (r *Reconciler) RemoveStatus() {
	ctx, cancel := context.WithTimeout(context.Background(), reportTimeout)
	defer cancel()
	if err := r.deps.SyncStore.Remove(ctx, r.status.ReplicaID); err != nil && r.deps.Logger != nil {
		r.deps.Logger.Warn("remove replica sync status failed", "error", err)
	}
}

// Status returns the aggregated sync status across all live replicas.
func (r *Reconciler) Status(ctx context.Context) brokercp.SyncStatus {
	desired, revErr := r.deps.DesiredRevisions(ctx)
	epoch, epochErr := r.currentSyncEpoch(ctx)
	listCtx, cancel := context.WithTimeout(ctx, reportTimeout)
	defer cancel()
	replicas, err := r.deps.SyncStore.List(listCtx)
	if err != nil {
		if r.deps.Logger != nil {
			r.deps.Logger.Warn("list replica sync status failed", "error", err)
		}
		replicas = nil
	}
	r.mu.Lock()
	local := r.status
	if local.StartedAt != nil {
		t := *local.StartedAt
		local.StartedAt = &t
	}
	if local.FinishedAt != nil {
		t := *local.FinishedAt
		local.FinishedAt = &t
	}
	local.AppliedRevisions = maps.Clone(local.AppliedRevisions)
	if revErr != nil {
		desired = local.AppliedRevisions
	} else {
		desired = maps.Clone(desired)
	}
	if epochErr != nil {
		epoch = r.epoch
	}
	r.mu.Unlock()
	replicas = slices.DeleteFunc(replicas, func(st brokercp.ReplicaSyncStatus) bool { return st.ReplicaID == local.ReplicaID })
	return AggregateSync(append(replicas, local), desired, epoch)
}

// AggregateSync computes cluster-wide sync state from replica reports.
func AggregateSync(replicas []brokercp.ReplicaSyncStatus, desired brokercp.RevisionVector, epoch uint64) brokercp.SyncStatus {
	slices.SortFunc(replicas, func(a, b brokercp.ReplicaSyncStatus) int {
		return strings.Compare(a.ReplicaID, b.ReplicaID)
	})
	out := brokercp.SyncStatus{State: brokercp.SyncSynced, TotalReplicas: len(replicas),
		DesiredRevisions: desired, DesiredEpoch: epoch, Replicas: replicas}
	versions := map[string]bool{}
	for i := range replicas {
		st := &replicas[i]
		if st.ConfigVersion != "" {
			versions[st.ConfigVersion] = true
		}
		switch {
		case st.State == brokercp.SyncFailed:
			out.FailedReplicas++
			out.State = brokercp.SyncFailed
			if out.FailedReplicas == 1 {
				out.LastError = st.LastError
			}
		case st.State == brokercp.SyncRunning:
			if out.State != brokercp.SyncFailed {
				out.State = brokercp.SyncRunning
			}
		case st.State == brokercp.SyncPending || !maps.Equal(st.AppliedRevisions, desired) || st.AppliedEpoch < epoch:
			st.State = brokercp.SyncPending
			if out.State == brokercp.SyncSynced {
				out.State = brokercp.SyncPending
			}
		default:
			st.State = brokercp.SyncSynced
			out.SyncedReplicas++
		}
	}
	out.GenerationCount = len(versions)
	return out
}

func requiresRestart(err error) bool {
	_, ok := errors.AsType[*controlplane.ReloadError](err)
	return ok
}
