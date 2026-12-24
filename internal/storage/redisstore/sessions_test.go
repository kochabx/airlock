package redisstore

import (
	"context"
	"errors"
	"fmt"
	"github.com/kochabx/airlock/internal/storage/memstore"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

type sessionTestStore interface {
	broker.SessionStore
}

// sessionTestStores returns the memory sessionTestStore and a Sessions sessionTestStore, which must behave alike.
func sessionTestStores(t *testing.T) map[string]sessionTestStore {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return map[string]sessionTestStore{"memory": &memstore.Sessions{}, "redis": Sessions{Client: client, Prefix: "airlock:"}}
}

func TestArtifactsScopedToOwner(t *testing.T) {
	for name, s := range sessionTestStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			if err := s.SaveArtifact(ctx, "a1", "alice", []byte("data")); err != nil {
				t.Fatal(err)
			}
			if raw, err := s.LoadArtifact(ctx, "a1", "alice"); err != nil || string(raw) != "data" {
				t.Fatalf("load: %q %v", raw, err)
			}
			if _, err := s.LoadArtifact(ctx, "a1", "bob"); !errors.Is(err, broker.ErrArtifactGone) {
				t.Fatalf("another owner read the artifact: %v", err)
			}
			if _, err := s.LoadArtifact(ctx, "missing", "alice"); !errors.Is(err, broker.ErrArtifactGone) {
				t.Fatalf("missing artifact: %v", err)
			}
		})
	}
}

func TestArtifactEvictionPerOwnerAndGlobal(t *testing.T) {
	for name, s := range sessionTestStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			for i := range broker.MaxOwnerArtifacts + 2 {
				if err := s.SaveArtifact(ctx, fmt.Sprint(i), "alice", []byte("x")); err != nil {
					t.Fatal(err)
				}
			}
			for i := range 2 {
				if _, err := s.LoadArtifact(ctx, fmt.Sprint(i), "alice"); !errors.Is(err, broker.ErrArtifactGone) {
					t.Fatalf("artifact %d survived the owner bound", i)
				}
			}
			if _, err := s.LoadArtifact(ctx, fmt.Sprint(broker.MaxOwnerArtifacts+1), "alice"); err != nil {
				t.Fatalf("newest artifact evicted: %v", err)
			}
			// Many owners: the sessionTestStore keeps its newest MaxArtifacts, never refuses.
			for i := range broker.MaxArtifacts + 10 {
				if err := s.SaveArtifact(ctx, "b", fmt.Sprint("owner-", i), []byte("x")); err != nil {
					t.Fatalf("save %d refused: %v", i, err)
				}
			}
			if _, err := s.LoadArtifact(ctx, "b", "owner-0"); !errors.Is(err, broker.ErrArtifactGone) {
				t.Fatal("oldest artifact survived the sessionTestStore bound")
			}
			if _, err := s.LoadArtifact(ctx, "b", fmt.Sprint("owner-", broker.MaxArtifacts+9)); err != nil {
				t.Fatalf("newest artifact evicted: %v", err)
			}
		})
	}
}

func TestRedisArtifactKeysShareOwnerSlot(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	defer client.Close()
	s := Sessions{Client: client, Prefix: "airlock:"}
	if err := s.SaveArtifact(t.Context(), "id", "owner", []byte("x")); err != nil {
		t.Fatal(err)
	}
	for _, key := range server.Keys() {
		if !strings.HasPrefix(key, "airlock:") {
			t.Fatalf("key %q escapes the prefix", key)
		}
		if key != "airlock:artifacts:all" && !strings.Contains(key, "{owner}") {
			t.Fatalf("key %q lacks the owner hash tag", key)
		}
	}
}

func TestActivationBounded(t *testing.T) {
	for name, s := range sessionTestStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			names := make([]string, maxActivated+10)
			for i := range names {
				names[i] = fmt.Sprint("tool-", i)
			}
			if err := s.Activate(ctx, "session", names); err != nil {
				t.Fatal(err)
			}
			got, err := s.Activated(ctx, "session")
			if err != nil || len(got) != maxActivated {
				t.Fatalf("activated %d (want %d): %v", len(got), maxActivated, err)
			}
			if other, _ := s.Activated(ctx, "other"); len(other) != 0 {
				t.Fatalf("activation crossed sessions: %v", other)
			}
		})
	}
}

func TestLoadArtifactRangeEdges(t *testing.T) {
	for name, s := range sessionTestStores(t) {
		r, ok := s.(interface {
			LoadArtifactRange(context.Context, string, string, int, int) ([]byte, error)
		})
		if !ok {
			continue
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			if err := s.SaveArtifact(ctx, "art-1", "alice", []byte("abcdef")); err != nil {
				t.Fatal(err)
			}
			if got, err := r.LoadArtifactRange(ctx, "art-1", "alice", 0, 0); err != nil || len(got) != 0 {
				t.Fatalf("end==0: got %q, %v; want empty nil", got, err)
			}
			if got, err := r.LoadArtifactRange(ctx, "art-1", "alice", 3, 2); err != nil || len(got) != 0 {
				t.Fatalf("end<=start: got %q, %v; want empty nil", got, err)
			}
			if got, err := r.LoadArtifactRange(ctx, "art-1", "alice", 10, 20); err != nil || len(got) != 0 {
				t.Fatalf("out-of-range live artifact: got %q, %v; want empty nil", got, err)
			}
			if _, err := r.LoadArtifactRange(ctx, "missing", "alice", 0, 10); !errors.Is(err, broker.ErrArtifactGone) {
				t.Fatalf("missing artifact: got %v, want ErrArtifactGone", err)
			}
		})
	}
}
