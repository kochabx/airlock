package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/kochabx/airlock/internal/audit"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/ingress/admin"
)

func newReconcilerTestGateway(t *testing.T) *Gateway {
	t.Helper()
	cfg := controlplane.Config{
		Storage: controlplane.Storage{Path: filepath.Join(t.TempDir(), "airlock.db")},
	}
	gw, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	return gw
}

func receiveSyncTest[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case got := <-ch:
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for configuration sync")
		var zero T
		return zero
	}
}

func TestReconcilerCoalescesAndRerunsWhenDirty(t *testing.T) {
	gw := newReconcilerTestGateway(t)
	build := gw.Plane.Build
	started := make(chan int32, 3)
	release := make(chan struct{})
	var count atomic.Int32
	gw.Plane.Build = func(ctx context.Context) (*controlplane.Snapshot[*runtime], error) {
		n := count.Add(1)
		started <- n
		if n == 1 {
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return build(ctx)
	}
	var writes sync.WaitGroup
	for range 12 {
		writes.Go(func() { gw.requestSync("burst") })
	}
	writes.Wait()
	if got := receiveSyncTest(t, started); got != 1 {
		t.Fatalf("first attempt = %d", got)
	}
	if got := gw.syncStatus(t.Context()).State; got != brokercp.SyncRunning {
		t.Fatalf("while blocked, state = %s", got)
	}
	attempt := gw.requestSync("during sync")
	close(release)
	if got := receiveSyncTest(t, started); got != 2 {
		t.Fatalf("second attempt = %d", got)
	}
	receiveSyncTest(t, attempt.Done())
	if attempt.Err() != nil {
		t.Fatal(attempt.Err())
	}
	if n := count.Load(); n != 2 {
		t.Fatalf("attempts = %d, want 2", n)
	}
}

func TestReconcilerRetriesAndKeepsServingSnapshot(t *testing.T) {
	gw := newReconcilerTestGateway(t)
	initial := gw.Plane.Current()
	build := gw.Plane.Build
	tries := make(chan time.Time, 4)
	var count atomic.Int32
	failure := errors.New("configuration build failed")
	gw.Plane.Build = func(ctx context.Context) (*controlplane.Snapshot[*runtime], error) {
		tries <- time.Now()
		if count.Add(1) < 3 {
			return nil, failure
		}
		return build(ctx)
	}
	first := gw.requestSync("failure")
	firstAt := receiveSyncTest(t, tries)
	receiveSyncTest(t, first.Done())
	if !errors.Is(first.Err(), failure) || gw.Plane.Current() != initial {
		t.Fatalf("failed attempt changed live snapshot or lost error: %v", first.Err())
	}
	if got := gw.syncStatus(t.Context()); got.State != brokercp.SyncFailed || got.FailedReplicas != 1 {
		t.Fatalf("failed status: %+v", got)
	}
	secondAt := receiveSyncTest(t, tries)
	if secondAt.Sub(firstAt) < syncBackoff[0] {
		t.Fatalf("retried too early: %s", secondAt.Sub(firstAt))
	}
	retry := gw.requestSync("manual")
	thirdAt := receiveSyncTest(t, tries)
	receiveSyncTest(t, retry.Done())
	if retry.Err() != nil || thirdAt.Sub(secondAt) >= syncBackoff[1] || gw.Plane.Current() == initial {
		t.Fatalf("manual retry did not interrupt backoff: elapsed %s, error %v", thirdAt.Sub(secondAt), retry.Err())
	}
}

func TestAggregateReplicaSync(t *testing.T) {
	target := brokercp.RevisionVector{"upstreams": "2", "exports": "1"}
	replicas := []brokercp.ReplicaSyncStatus{
		{ReplicaID: "a", State: brokercp.SyncSynced, AppliedRevisions: target, AppliedEpoch: 2},
		{ReplicaID: "b", State: brokercp.SyncSynced, AppliedRevisions: target, AppliedEpoch: 1},
	}
	result := aggregateSync(replicas, target, 2)
	if result.State != brokercp.SyncPending || result.SyncedReplicas != 1 || result.TotalReplicas != 2 {
		t.Fatalf("stale epoch: %+v", result)
	}
	replicas[1].State = brokercp.SyncRunning
	if result := aggregateSync(replicas, target, 2); result.State != brokercp.SyncRunning {
		t.Fatalf("working replica: %+v", result)
	}
	replicas[1].State, replicas[1].LastError = brokercp.SyncFailed, "configuration invalid"
	if result := aggregateSync(replicas, target, 2); result.State != brokercp.SyncFailed || result.FailedReplicas != 1 || result.LastError == "" {
		t.Fatalf("failed replica: %+v", result)
	}
	replicas[1] = brokercp.ReplicaSyncStatus{ReplicaID: "b", State: brokercp.SyncSynced, AppliedRevisions: target, AppliedEpoch: 2}
	if result := aggregateSync(replicas, target, 2); result.State != brokercp.SyncSynced || result.SyncedReplicas != 2 {
		t.Fatalf("converged: %+v", result)
	}
}

func TestReconcilerRemovesReplicaOnClose(t *testing.T) {
	gw := newReconcilerTestGateway(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	store := gw.store.SyncStatus
	for {
		active, err := store.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(active) == 1 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("replica did not report its initial state")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if active, err := store.List(ctx); err != nil || len(active) != 0 {
		t.Fatalf("replica still registered: %+v %v", active, err)
	}
}

func TestReconcilerSharedEpochAndRevision(t *testing.T) {
	redis := miniredis.RunT(t)
	sharedStorage(t, &controlplane.Redis{Address: redis.Addr()})
	first := newReconcilerTestGateway(t)
	second := newReconcilerTestGateway(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	waitForCluster := func(epoch uint64) {
		t.Helper()
		for {
			status := second.syncStatus(ctx)
			if status.DesiredEpoch == epoch && status.SyncedReplicas == 2 {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatalf("cluster did not converge to epoch %d: %+v", epoch, status)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	waitForCluster(0)
	if _, err := first.govSvc.UpdateLimits(ctx, controlplane.Limits{PerPrincipal: 11}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := (adminAPI{first}).Sync(ctx, true); err != nil {
		t.Fatal(err)
	}
	waitForCluster(1)
	if got := second.rt().effectiveCfg.Limits.PerPrincipal; got != 11 {
		t.Fatalf("other replica's applied limit = %d, want 11", got)
	}
	if _, err := (roleAPI{first}).Create(ctx, admin.RoleRequest{Name: "shared-role", Enabled: true}, "admin"); err != nil {
		t.Fatal(err)
	}
	waitForCluster(1)
	if got := second.rt().effectiveCfg.Roles["shared-role"]; !got.Enabled {
		t.Fatal("role revision did not reach the other replica")
	}
}

func TestReconcilerExportsRevisionConverges(t *testing.T) {
	gw := newReconcilerTestGateway(t)
	ctx := t.Context()

	if _, err := gw.store.Exports.Put(ctx, brokercp.ExportRecord{
		Kind:    brokercp.ExportKindRule,
		ID:      "r1",
		Enabled: true,
		Spec:    []byte(`{"name":"r1","upstream":"missing","match":["*"],"access":"read"}`),
	}, "admin", 0); err != nil {
		t.Fatalf("Put export rule: %v", err)
	}
	gw.requestSync("exports", brokercp.PendingExports)
	if err := gw.WaitSync(ctx); err != nil {
		t.Fatalf("WaitSync: %v", err)
	}

	desired, err := gw.desiredRevisions(ctx)
	if err != nil {
		t.Fatalf("desiredRevisions: %v", err)
	}
	applied := revisionsOf(gw.rt())
	if !maps.Equal(desired, applied) {
		t.Fatalf("revisions did not converge: desired=%+v applied=%+v", desired, applied)
	}

	var syncs atomic.Int32
	origBuild := gw.Plane.Build
	gw.Plane.Build = func(ctx context.Context) (*controlplane.Snapshot[*runtime], error) {
		syncs.Add(1)
		return origBuild(ctx)
	}
	gw.reconciler.Load().TriggerRevisionCheck()
	time.Sleep(250 * time.Millisecond)
	if n := syncs.Load(); n != 0 {
		t.Fatalf("expected 0 extra syncs after convergence, got %d", n)
	}
}
