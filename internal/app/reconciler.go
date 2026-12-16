package app

import (
	"context"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
)

const (
	syncDebounce         = 100 * time.Millisecond
	syncTimeout          = 60 * time.Second
	revisionPollInterval = 15 * time.Second
	replicaTTL           = 45 * time.Second
)

var syncBackoff = [...]time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second}

type syncAttempt struct {
	done    chan struct{}
	version string
	err     error
}

type configReconciler struct {
	mu      sync.Mutex
	status  broker.ReplicaSyncStatus
	target  broker.RevisionVector
	epoch   uint64
	latest  *syncAttempt
	pending *syncAttempt
	reason  string
	wake    chan struct{}
	report  chan struct{}
	check   chan struct{}
}

func revisionsOf(rt *runtime) broker.RevisionVector {
	return broker.RevisionVector{Upstreams: rt.upstreamsRev, Exports: rt.revision, Governance: rt.governanceRev, Roles: rt.rolesRev}
}

func (gw *Gateway) initReconciler() {
	r := &gw.syncer
	host := os.Getenv("POD_NAME")
	if host == "" {
		host = os.Getenv("HOSTNAME")
	}
	if host == "" {
		host = "airlock"
	}
	snapshot := gw.Plane.Current()
	r.status = broker.ReplicaSyncStatus{
		ReplicaID: host + "-" + uuid.NewV4().String()[:12],
		State:     broker.SyncSynced, ConfigVersion: snapshot.Version,
		AppliedRevisions: revisionsOf(snapshot.Value), UpdatedAt: time.Now().UTC(),
	}
	r.target = r.status.AppliedRevisions
	r.wake = make(chan struct{}, 1)
	r.report = make(chan struct{}, 1)
	wakeSync(r.report)
	wakeSync(r.check)
}

func wakeSync(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// requestSync groups writes that have not yet begun into one attempt. Its
// completion can be observed even if a later attempt starts before a waiter runs.
func (gw *Gateway) requestSync(reason string, kinds ...broker.PendingKind) *syncAttempt {
	r := &gw.syncer
	r.mu.Lock()
	attempt := r.enqueue(reason)
	r.mu.Unlock()
	for _, kind := range kinds {
		gw.notifyPending(kind)
	}
	return attempt
}

func (r *configReconciler) enqueue(reason string) *syncAttempt {
	if r.pending == nil {
		r.pending = &syncAttempt{done: make(chan struct{})}
	}
	r.latest = r.pending
	r.reason = reason
	if r.status.State != broker.SyncRunning {
		r.status.State = broker.SyncPending
		r.status.Reason = reason
		r.status.LastError = ""
		r.status.UpdatedAt = time.Now().UTC()
		wakeSync(r.report)
	}
	wakeSync(r.wake)
	return r.latest
}

// WaitSync waits for the first attempt covering requests queued before this call.
func (gw *Gateway) WaitSync(ctx context.Context) error {
	r := &gw.syncer
	r.mu.Lock()
	attempt := r.latest
	r.mu.Unlock()
	if attempt == nil {
		return nil
	}
	_, err := gw.waitSync(ctx, attempt)
	return err
}

func (gw *Gateway) waitSync(ctx context.Context, attempt *syncAttempt) (string, error) {
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-gw.bgctx.Done():
		return "", context.Canceled
	case <-attempt.done:
		return attempt.version, attempt.err
	}
}

func (gw *Gateway) runReconciler(ctx context.Context) {
	r := &gw.syncer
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
		for ctx.Err() == nil {
			r.mu.Lock()
			attempt := r.pending
			r.pending = nil
			select {
			case <-r.wake:
			default:
			}
			now := time.Now().UTC()
			r.status.State = broker.SyncRunning
			r.status.StartedAt = &now
			r.status.FinishedAt = nil
			r.status.UpdatedAt = now
			r.status.LastError = ""
			r.status.Reason = r.reason
			r.mu.Unlock()
			wakeSync(r.report)

			snapshot, epoch, err := gw.syncOnce(ctx)

			r.mu.Lock()
			now = time.Now().UTC()
			r.status.FinishedAt = &now
			r.status.UpdatedAt = now
			if err != nil {
				r.status.State = broker.SyncFailed
				r.status.LastError = sanitizeStatusMessage(gw.scrubLine(err.Error()))
			} else {
				r.status.State = broker.SyncSynced
				r.status.ConfigVersion = snapshot.Version
				r.status.AppliedRevisions = revisionsOf(snapshot.Value)
				r.status.AppliedEpoch = epoch
			}
			dirty := r.pending != nil
			if dirty {
				r.status.State = broker.SyncPending
				r.status.Reason = r.reason
				r.status.LastError = ""
			}
			if attempt != nil {
				attempt.version, attempt.err = r.status.ConfigVersion, err
				close(attempt.done)
			}
			r.mu.Unlock()
			wakeSync(r.report)

			if dirty {
				retries = 0
				continue
			}
			if err == nil {
				break
			}
			gw.logger.Warn("configuration sync failed", "error", err)
			delay := syncBackoff[min(retries, len(syncBackoff)-1)]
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

func (gw *Gateway) syncOnce(ctx context.Context) (*controlplane.Snapshot[*runtime], uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, syncTimeout)
	defer cancel()
	r := &gw.syncer
	target, err := gw.desiredRevisions(ctx)
	if err != nil {
		return nil, 0, err
	}
	epoch, epochErr := gw.currentSyncEpoch(ctx)
	r.mu.Lock()
	r.target = target
	if epochErr == nil {
		r.epoch = epoch
	} else {
		epoch = r.status.AppliedEpoch
	}
	r.mu.Unlock()

	if err := gw.resolveUpstreamImages(ctx); err != nil {
		return nil, 0, err
	}
	snapshot, err := gw.Plane.Sync(ctx)
	return snapshot, epoch, err
}

func (gw *Gateway) desiredRevisions(ctx context.Context) (rev broker.RevisionVector, err error) {
	if gw.ToolReviews != nil {
		rev.Exports, err = gw.ToolReviews.Revision(ctx)
		if err != nil {
			return rev, err
		}
	}
	if gw.store.Upstreams != nil {
		rev.Upstreams, err = gw.store.Upstreams.Revision(ctx)
		if err != nil {
			return rev, err
		}
	}
	if gw.store.Roles != nil {
		rev.Roles, err = gw.store.Roles.Revision(ctx)
		if err != nil {
			return rev, err
		}
	}
	if gw.store.Governance != nil {
		rev.Governance, err = gw.store.Governance.Revision(ctx)
	}
	return rev, err
}

func (gw *Gateway) currentSyncEpoch(ctx context.Context) (uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, pendingAnnounceTimeout)
	defer cancel()
	epoch, err := gw.store.SyncStatus.CurrentEpoch(ctx)
	if err != nil && ctx.Err() != context.Canceled {
		gw.logger.Warn("read sync epoch failed", "error", err)
	}
	return epoch, err
}

// watchRevisions coalesces Redis hints into revision checks and also detects
// changes when a replica misses a notification.
func (gw *Gateway) watchRevisions(ctx context.Context) {
	tick := time.NewTicker(revisionPollInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-gw.syncer.check:
		case <-tick.C:
		}
		gw.syncRevisions(ctx)
	}
}

func (gw *Gateway) syncRevisions(ctx context.Context) {
	rev, revErr := gw.desiredRevisions(ctx)
	epoch, epochErr := gw.currentSyncEpoch(ctx)
	r := &gw.syncer
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending != nil {
		return
	}
	applied, appliedEpoch := r.status.AppliedRevisions, r.status.AppliedEpoch
	if r.status.State == broker.SyncRunning || r.status.State == broker.SyncFailed {
		applied, appliedEpoch = r.target, r.epoch
	}
	if (revErr == nil && rev != applied) || (epochErr == nil && epoch > appliedEpoch) {
		r.enqueue("revision")
	}
}

func (gw *Gateway) reportSyncStatus(ctx context.Context) {
	r := &gw.syncer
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
			gw.pendingHub.Publish(broker.PendingSync)
		}
		r.mu.Lock()
		st := r.status
		r.mu.Unlock()
		reportCtx, cancel := context.WithTimeout(ctx, pendingAnnounceTimeout)
		err := gw.store.SyncStatus.Report(reportCtx, st, replicaTTL)
		cancel()
		if err != nil && ctx.Err() == nil {
			gw.logger.Warn("report replica sync status failed", "error", err)
		}
		if changed && gw.store.Pending != nil {
			gw.notifyPending(broker.PendingSync)
		}
	}
}

func (gw *Gateway) removeSyncStatus() {
	ctx, cancel := context.WithTimeout(context.Background(), pendingAnnounceTimeout)
	defer cancel()
	if err := gw.store.SyncStatus.Remove(ctx, gw.syncer.status.ReplicaID); err != nil {
		gw.logger.Warn("remove replica sync status failed", "error", err)
	}
}

func (gw *Gateway) syncStatus(ctx context.Context) broker.SyncStatus {
	r := &gw.syncer
	desired, revErr := gw.desiredRevisions(ctx)
	epoch, epochErr := gw.currentSyncEpoch(ctx)
	listCtx, cancel := context.WithTimeout(ctx, pendingAnnounceTimeout)
	defer cancel()
	replicas, err := gw.store.SyncStatus.List(listCtx)
	if err != nil {
		gw.logger.Warn("list replica sync status failed", "error", err)
		replicas = nil
	}
	r.mu.Lock()
	local := r.status
	if revErr != nil {
		desired = local.AppliedRevisions
	}
	if epochErr != nil {
		epoch = r.epoch
	}
	r.mu.Unlock()
	replicas = slices.DeleteFunc(replicas, func(st broker.ReplicaSyncStatus) bool { return st.ReplicaID == local.ReplicaID })
	return aggregateSync(append(replicas, local), desired, epoch)
}

func aggregateSync(replicas []broker.ReplicaSyncStatus, desired broker.RevisionVector, epoch uint64) broker.SyncStatus {
	slices.SortFunc(replicas, func(a, b broker.ReplicaSyncStatus) int {
		return strings.Compare(a.ReplicaID, b.ReplicaID)
	})
	out := broker.SyncStatus{State: broker.SyncSynced, TotalReplicas: len(replicas), DesiredRevisions: desired, DesiredEpoch: epoch, Replicas: replicas}
	for i := range replicas {
		st := &replicas[i]
		switch {
		case st.State == broker.SyncFailed:
			out.FailedReplicas++
			out.State = broker.SyncFailed
			if out.FailedReplicas == 1 {
				out.LastError = st.LastError
			}
		case st.State == broker.SyncRunning:
			if out.State != broker.SyncFailed {
				out.State = broker.SyncRunning
			}
		case st.State == broker.SyncPending || st.AppliedRevisions != desired || st.AppliedEpoch < epoch:
			st.State = broker.SyncPending
			if out.State == broker.SyncSynced {
				out.State = broker.SyncPending
			}
		default:
			st.State = broker.SyncSynced
			out.SyncedReplicas++
		}
	}
	return out
}
