package app

import (
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/storage/planstore"
	"github.com/kochabx/airlock/internal/storage/redisstore"
	"github.com/kochabx/airlock/internal/storage/session"
	"path/filepath"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/egress"
	"github.com/kochabx/airlock/internal/storage/accounts"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

// TestLocalStorageSurvivesRestart: local mode keeps plans, accounts, tool
// reviews and audit events in one SQLite file and counters in memory.
func TestLocalStorageSurvivesRestart(t *testing.T) {
	cfg := controlplane.Storage{Mode: controlplane.StorageSQLite, Path: filepath.Join(t.TempDir(), "state", "airlock.db")}
	b, err := OpenStores(t.Context(), cfg, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if b.Shared() || b.Accounts == nil || b.Reviews == nil || b.Audit == nil {
		t.Fatalf("local backend incomplete: %+v", b)
	}
	if _, ok := b.Limiter.(*connector.LocalLimiter); !ok {
		t.Fatalf("local limiter = %T", b.Limiter)
	}
	if _, ok := b.Sessions.(*session.Memory); !ok {
		t.Fatalf("local sessions = %T", b.Sessions)
	}
	if _, ok := b.Salts(0).(*egress.MemorySalts); !ok {
		t.Fatal("local salts are not in memory")
	}
	plan, err := b.Plans.Create(t.Context(), plans.Plan{ID: "p1", Tool: "k8s.scale", Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Accounts.Create(t.Context(), "alice", accounts.Profile{Roles: []string{"admin"}}); err != nil {
		t.Fatal(err)
	}
	if err := b.Audit.Write(t.Context(), audit.Event{TraceID: "t1", Tool: "k8s.scale", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}

	b, err = OpenStores(t.Context(), cfg, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if got, err := b.Plans.Get(t.Context(), plan.ID); err != nil || got.Tool != "k8s.scale" {
		t.Fatalf("plan lost on restart: %+v %v", got, err)
	}
	if u, err := b.Accounts.Get(t.Context(), "alice"); err != nil || u.Username != "alice" {
		t.Fatalf("account lost on restart: %+v %v", u, err)
	}
	if events, err := b.Audit.Search(t.Context(), broker.AuditQuery{TraceID: "t1"}); err != nil || len(events) != 1 {
		t.Fatalf("audit lost on restart: %d events, %v", len(events), err)
	}
}

// TestMemoryStorageHasNoAccounts: development mode keeps nothing and has no
// users, but still reviews tools (in memory) so rules can expand.
func TestMemoryStorageHasNoAccounts(t *testing.T) {
	b, err := OpenStores(t.Context(), controlplane.Storage{Mode: controlplane.StorageMemory}, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if b.Accounts != nil || b.Reviews == nil {
		t.Fatalf("memory backend: accounts %v reviews %v", b.Accounts, b.Reviews)
	}
	if _, ok := b.Plans.(*planstore.Memory); !ok {
		t.Fatalf("memory plans = %T", b.Plans)
	}
}

// TestSharedStorageUsesRedis: shared mode puts every counter in Redis and
// fails to open (closing what it opened) when Redis is unreachable.
func TestSharedStorageUsesRedis(t *testing.T) {
	db, err := sqldb.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	server := miniredis.RunT(t)
	cfg := controlplane.Storage{Mode: controlplane.StoragePostgres, Redis: &controlplane.Redis{Address: server.Addr()}}
	b, err := OpenStores(t.Context(), cfg, StoreOptions{DB: db})
	if err != nil {
		t.Fatal(err)
	}
	if !b.Shared() {
		t.Fatal("shared backend has no Redis")
	}
	for name, ok := range map[string]bool{
		"limiter":  isType[redisstore.Limiter](b.Limiter),
		"counter":  isType[redisstore.Counter](b.Counter),
		"drift":    isType[redisstore.Drift](b.Drift),
		"replay":   isType[redisstore.Replay](b.Replay),
		"loop":     isType[redisstore.LoopTraces](b.LoopTraces),
		"sessions": isType[session.Redis](b.Sessions),
		"salts":    isType[redisstore.Salts](b.Salts(0)),
	} {
		if !ok {
			t.Errorf("%s is not in Redis", name)
		}
	}
	if err := b.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.PingContext(t.Context()); err != nil {
		t.Fatalf("backend closed a database it did not open: %v", err)
	}

	server.Close()
	if _, err := OpenStores(t.Context(), cfg, StoreOptions{DB: db, Timeout: 200e6}); err == nil {
		t.Fatal("opened shared storage without Redis")
	}
}

func isType[T any](v any) bool {
	_, ok := v.(T)
	return ok
}
