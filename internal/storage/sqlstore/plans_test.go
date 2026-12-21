package sqlstore

import (
	"context"
	"errors"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/storage/memstore"

	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// TestPlanExpiryVirtualClock checks TTL handling on a deterministic clock.
func TestPlanExpiryVirtualClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := memstore.NewPlanStore()
		plan, _ := store.Create(t.Context(), plans.Plan{Owner: "agent", Hash: "h", NeedsApproval: true, Expires: time.Now().Add(10 * time.Minute)})
		time.Sleep(9*time.Minute + 59*time.Second)
		if _, err := store.Approve(t.Context(), plan.ID, plans.Reviewer{Subject: "reviewer", SystemRoles: []string{iam.RoleApprover}}); err != nil {
			t.Fatalf("plan expired early: %v", err)
		}
		time.Sleep(2 * time.Second)
		if _, err := store.Claim(t.Context(), plan.ID, "agent", "h"); !errors.Is(err, plans.ErrUnavailable) {
			t.Fatalf("expired plan claimed: %v", err)
		}
	})
}

// stores returns a memory store and two PlanStore stores sharing one SQLite file,
// standing in for two gateway replicas.
func stores(t *testing.T) map[string][2]plans.Store {
	path := filepath.Join(t.TempDir(), "plans.db")
	a, err := openTestSQL(t, "sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := openTestSQL(t, "sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// The same tests run against an encrypted store; both replicas share
	// the key.
	sealedPath := filepath.Join(t.TempDir(), "sealed.db")
	key, _ := ParseEncryptionKey(strings.Repeat("ab", 32))
	sealed := [2]plans.Store{}
	for i := range sealed {
		s, err := openTestSQL(t, "sqlite", sealedPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Encrypt(key, true); err != nil {
			t.Fatal(err)
		}
		sealed[i] = s
	}
	memory := memstore.NewPlanStore()
	out := map[string][2]plans.Store{"memory": {memory, memory}, "sqlite": {a, b}, "sqlite-encrypted": sealed}
	if pg, ok := postgresPair(t); ok {
		out["postgres"] = [2]plans.Store{pg[0], pg[1]}
	}
	return out
}

func TestStoresApprovalAndOnlyOneClaim(t *testing.T) {
	for name, pair := range stores(t) {
		t.Run(name, func(t *testing.T) {
			store, replica := pair[0], pair[1]
			plan, err := store.Create(t.Context(), plans.Plan{Owner: "agent", Hash: "h", NeedsApproval: true, Quorum: 1, Expires: time.Now().Add(time.Minute)})
			if err != nil || plan.State != plans.Planned {
				t.Fatalf("create: %v %s", err, plan.State)
			}
			if _, err := store.Claim(t.Context(), plan.ID, "agent", "h"); err == nil {
				t.Fatal("unapproved plan was claimed")
			}
			if _, err := store.Approve(t.Context(), plan.ID, plans.Reviewer{Subject: "agent", SystemRoles: []string{iam.RoleApprover}}); !errors.Is(err, plans.ErrSelfReview) {
				t.Fatalf("requester approved their own plan: %v", err)
			}
			if _, err := replica.Approve(t.Context(), plan.ID, plans.Reviewer{Subject: "reviewer", SystemRoles: []string{iam.RoleApprover}}); err != nil {
				t.Fatal(err)
			}
			if err := store.Reject(t.Context(), plan.ID, plans.Reviewer{Subject: "reviewer", SystemRoles: []string{iam.RoleApprover}}); err == nil {
				t.Fatal("approved plan was rejected afterwards")
			}
			if _, err := store.Claim(t.Context(), plan.ID, "other", "h"); err == nil {
				t.Fatal("other identity claimed plan")
			}
			if _, err := store.Claim(t.Context(), plan.ID, "agent", "tampered"); err == nil {
				t.Fatal("plan claimed with a different hash")
			}
			var claims atomic.Int32
			var group sync.WaitGroup
			for i := range 20 {
				group.Go(func() {
					s := store
					if i%2 == 1 {
						s = replica
					}
					if _, err := s.Claim(t.Context(), plan.ID, "agent", "h"); err == nil {
						claims.Add(1)
					}
				})
			}
			group.Wait()
			if claims.Load() != 1 {
				t.Fatalf("got %d claims", claims.Load())
			}
			if err := store.Complete(t.Context(), plan.ID, plans.Unknown, "", nil); err != nil {
				t.Fatal(err)
			}
			if err := store.Complete(t.Context(), plan.ID, plans.Succeeded, "1", nil); err == nil {
				t.Fatal("unknown outcome was overwritten without reconciliation")
			}
			unknown, _ := replica.List(t.Context(), plans.Filter{State: plans.Unknown, Limit: 10})
			if len(unknown) != 1 {
				t.Fatalf("unknown plan not listed: %v", unknown)
			}
			if err := replica.Resolve(t.Context(), plan.ID, plans.Succeeded, "77"); err != nil {
				t.Fatal(err)
			}
			if got, _ := store.Get(t.Context(), plan.ID); got.State != plans.Succeeded || got.ExecutionID != "77" {
				t.Fatalf("resolution not stored: %+v", got)
			}
		})
	}
}

func TestStoresRejectExpireBreakGlass(t *testing.T) {
	for name, pair := range stores(t) {
		t.Run(name, func(t *testing.T) {
			store := pair[0]
			rejected, _ := store.Create(t.Context(), plans.Plan{Owner: "agent", Hash: "h", NeedsApproval: true, Expires: time.Now().Add(time.Minute)})
			if err := store.Reject(t.Context(), rejected.ID, plans.Reviewer{Subject: "reviewer", SystemRoles: []string{iam.RoleApprover}}); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Claim(t.Context(), rejected.ID, "agent", "h"); err == nil {
				t.Fatal("rejected plan was claimed")
			}
			expired, _ := store.Create(t.Context(), plans.Plan{Owner: "agent", Hash: "h", Expires: time.Now().Add(-time.Second)})
			if _, err := store.Claim(t.Context(), expired.ID, "agent", "h"); err == nil {
				t.Fatal("expired plan was claimed")
			}
			urgent, _ := store.Create(t.Context(), plans.Plan{Owner: "agent", Hash: "h", NeedsApproval: true, Quorum: 3, Expires: time.Now().Add(time.Minute)})
			if _, err := store.BreakGlass(t.Context(), urgent.ID, plans.Reviewer{Subject: "oncall", SystemRoles: []string{iam.RoleBreakGlass}}, ""); err == nil {
				t.Fatal("break-glass without a reason")
			}
			plan, err := store.BreakGlass(t.Context(), urgent.ID, plans.Reviewer{Subject: "oncall", SystemRoles: []string{iam.RoleBreakGlass}}, "SEV1 outage")
			if err != nil || plan.State != plans.Approved || !plan.BreakGlass {
				t.Fatalf("break-glass failed: %v %+v", err, plan)
			}
		})
	}
}

// TestListKeepsNewestPlans: once a store holds more plans than the limit,
// listings return the newest ones (oldest first), so review queues never
// lose fresh plans behind history.
func TestListKeepsNewestPlans(t *testing.T) {
	for name, pair := range stores(t) {
		t.Run(name, func(t *testing.T) {
			store := pair[0]
			var ids []string
			for i := range 205 {
				p, err := store.Create(t.Context(), plans.Plan{Owner: "agent", Tool: "t", Hash: "h", Expires: time.Now().Add(time.Hour), NeedsApproval: true, Quorum: 1, Args: map[string]any{"i": i}})
				if err != nil {
					t.Fatal(err)
				}
				ids = append(ids, p.ID)
			}
			plans, err := store.List(t.Context(), plans.Filter{Limit: 200})
			if err != nil || len(plans) != 200 {
				t.Fatalf("list: %d %v", len(plans), err)
			}
			if plans[0].ID != ids[5] || plans[199].ID != ids[204] {
				t.Fatalf("got %s..%s, want the newest 200 oldest first", plans[0].ID, plans[199].ID)
			}
		})
	}
}

// TestMemoryStoreRecyclesFinishedPlans: executed plans leave the memory
// store a day after expiry, so a long-running gateway never fills it up;
// plans still awaiting reconciliation stay.
func TestMemoryStoreRecyclesFinishedPlans(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := memstore.NewPlanStore()
		var unknown string
		for i := range 4096 {
			p, err := store.Create(t.Context(), plans.Plan{Owner: "agent", Hash: "h", Expires: time.Now().Add(10 * time.Minute)})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Claim(t.Context(), p.ID, "agent", "h"); err != nil {
				t.Fatal(err)
			}
			state := plans.Succeeded
			if i == 0 {
				state, unknown = plans.Unknown, p.ID
			}
			if err := store.Complete(t.Context(), p.ID, state, "", nil); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := store.Create(t.Context(), plans.Plan{Owner: "agent", Hash: "h", Expires: time.Now().Add(10 * time.Minute)}); err == nil {
			t.Fatal("store grew past its capacity")
		}
		time.Sleep(25 * time.Hour)
		if _, err := store.Create(t.Context(), plans.Plan{Owner: "agent", Hash: "h", Expires: time.Now().Add(10 * time.Minute)}); err != nil {
			t.Fatalf("finished plans were not recycled: %v", err)
		}
		if p, err := store.Get(t.Context(), unknown); err != nil || p.State != plans.Unknown {
			t.Fatalf("unreconciled plan dropped: %v %v", p.State, err)
		}
	})
}

func TestListByOwners(t *testing.T) {
	for name, pair := range stores(t) {
		t.Run(name, func(t *testing.T) {
			store := pair[0]
			for _, owner := range []string{"svc-a", "svc-b", "human"} {
				if _, err := store.Create(t.Context(), plans.Plan{Owner: owner, Tool: "t", Hash: "h", Expires: time.Now().Add(time.Hour)}); err != nil {
					t.Fatal(err)
				}
			}
			got, err := store.List(t.Context(), plans.Filter{Owners: []string{"svc-a", "svc-b"}})
			if err != nil || len(got) != 2 {
				t.Fatalf("owners filter: %d %v", len(got), err)
			}
			for _, p := range got {
				if p.Owner == "human" {
					t.Fatal("a plan of another owner matched")
				}
			}
			if none, err := store.List(t.Context(), plans.Filter{Owners: []string{}}); err != nil || len(none) != 0 {
				t.Fatalf("empty owners matched %d: %v", len(none), err)
			}
		})
	}
}

func TestListByToolAndRequesterAndExpire(t *testing.T) {
	for name, pair := range stores(t) {
		t.Run(name, func(t *testing.T) {
			store := pair[0]
			now := time.Now()
			if _, err := store.Create(t.Context(), plans.Plan{Owner: "alice", Tool: "k8s.apply", Hash: "h1", NeedsApproval: true, Quorum: 1, Expires: now.Add(-time.Minute)}); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Create(t.Context(), plans.Plan{Owner: "bob", Tool: "sql.exec", Hash: "h2", NeedsApproval: true, Quorum: 1, Expires: now.Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			byTool, err := store.List(t.Context(), plans.Filter{Tool: "k8s.apply"})
			if err != nil || len(byTool) != 1 || byTool[0].Owner != "alice" {
				t.Fatalf("tool filter: %+v %v", byTool, err)
			}
			byReq, err := store.List(t.Context(), plans.Filter{Owner: "bob"})
			if err != nil || len(byReq) != 1 || byReq[0].Tool != "sql.exec" {
				t.Fatalf("requester filter: %+v %v", byReq, err)
			}
			expired, err := store.Expire(t.Context(), now)
			if err != nil || len(expired) != 1 || expired[0].Owner != "alice" {
				t.Fatalf("expire: %+v %v", expired, err)
			}
		})
	}
}

func TestInspectRejectedAndExpiredPlans(t *testing.T) {
	for name, pair := range stores(t) {
		t.Run(name, func(t *testing.T) {
			store := pair[0]
			inspector, ok := store.(interface {
				Inspect(context.Context, string) (plans.Plan, error)
			})
			if !ok {
				t.Fatalf("%s does not implement Inspect", name)
			}
			now := time.Now()
			// Rejected plan whose approval window later passed.
			rej, err := store.Create(t.Context(), plans.Plan{
				Owner: "alice", Tool: "sql.exec", Hash: "h1", NeedsApproval: true, Quorum: 1,
				Expires: now.Add(time.Minute),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Reject(t.Context(), rej.ID, plans.Reviewer{Subject: "rev", SystemRoles: []string{iam.RoleApprover}}); err != nil {
				t.Fatal(err)
			}
			// Expired plan (already past Expires).
			exp, err := store.Create(t.Context(), plans.Plan{
				Owner: "bob", Tool: "k8s.apply", Hash: "h2", NeedsApproval: true, Quorum: 1,
				Expires: now.Add(-time.Minute),
			})
			if err != nil {
				t.Fatal(err)
			}
			// Get still treats expired plans as unavailable.
			if _, err := store.Get(t.Context(), exp.ID); !errors.Is(err, plans.ErrUnavailable) {
				t.Fatalf("Get expired plan = %v, want ErrUnavailable", err)
			}
			// Inspect returns both rejected and expired plans with the same state as List.
			gotRej, err := inspector.Inspect(t.Context(), rej.ID)
			if err != nil || gotRej.State != plans.Rejected {
				t.Fatalf("Inspect rejected = %+v %v", gotRej, err)
			}
			gotExp, err := inspector.Inspect(t.Context(), exp.ID)
			if err != nil || gotExp.State != plans.Expired {
				t.Fatalf("Inspect expired = %+v %v", gotExp, err)
			}
		})
	}
}

func TestLegacyGrantExpiresOnRead(t *testing.T) {
	store, err := openTestSQL(t, "sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []plans.GrantState{plans.GrantPending, plans.GrantActive, plans.GrantRevoked} {
		doc := `{"state":"` + string(state) + `","subject":"requester","environment":"production","expires":"2099-01-01T00:00:00Z"}`
		got, err := store.unmarshalGrant("legacy", doc)
		if err != nil {
			t.Fatal(err)
		}
		want := plans.GrantExpired
		if state == plans.GrantRevoked {
			want = state
		}
		if got.State != want || got.Subject != "requester" {
			t.Errorf("legacy %s window: got %+v, want %s", state, got, want)
		}
	}
}
