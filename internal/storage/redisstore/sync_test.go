package redisstore

import (
	"reflect"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/redis/go-redis/v9"
)

func TestRedisSyncStatus(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	store := SyncStatus{Client: client, Prefix: Prefix}
	ctx := t.Context()

	if epoch, err := store.CurrentEpoch(ctx); epoch != 0 || err != nil {
		t.Fatalf("initial epoch: %d, %v", epoch, err)
	}
	for want := uint64(1); want <= 2; want++ {
		if epoch, err := store.BumpEpoch(ctx); epoch != want || err != nil {
			t.Fatalf("bump epoch: %d, %v", epoch, err)
		}
	}
	if epoch, err := store.CurrentEpoch(ctx); epoch != 2 || err != nil {
		t.Fatalf("current epoch: %d, %v", epoch, err)
	}

	status := controlplane.ReplicaSyncStatus{
		ReplicaID: "first", State: controlplane.SyncRunning, AppliedEpoch: 1,
		AppliedRevisions: controlplane.RevisionVector{"governance": "3"},
	}
	if err := store.Report(ctx, status, 45*time.Second); err != nil {
		t.Fatal(err)
	}
	server.FastForward(15 * time.Second)
	if err := store.Report(ctx, status, 45*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := store.Report(ctx, controlplane.ReplicaSyncStatus{ReplicaID: "expired"}, time.Second); err != nil {
		t.Fatal(err)
	}
	server.FastForward(31 * time.Second)
	got, err := store.List(ctx)
	if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], status) {
		t.Fatalf("active replicas: %+v, %v", got, err)
	}
	if n, err := client.SCard(ctx, Prefix+"sync:replicas").Result(); n != 1 || err != nil {
		t.Fatalf("expired member not cleaned: %d, %v", n, err)
	}
	if err := store.Remove(ctx, status.ReplicaID); err != nil {
		t.Fatal(err)
	}
	if got, err := store.List(ctx); len(got) != 0 || err != nil {
		t.Fatalf("remaining replicas: %+v, %v", got, err)
	}
}
