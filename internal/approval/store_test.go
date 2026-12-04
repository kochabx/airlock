package approval

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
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
		store := NewMemory()
		plan, _ := store.Create(t.Context(), Plan{Owner: "agent", Hash: "h", NeedsApproval: true, Expires: time.Now().Add(10 * time.Minute)})
		time.Sleep(9*time.Minute + 59*time.Second)
		if _, err := store.Approve(t.Context(), plan.ID, Reviewer{Subject: "reviewer"}); err != nil {
			t.Fatalf("plan expired early: %v", err)
		}
		time.Sleep(2 * time.Second)
		if _, err := store.Claim(t.Context(), plan.ID, "agent", "h"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expired plan claimed: %v", err)
		}
	})
}

// stores returns a memory store and two SQL stores sharing one SQLite file,
// standing in for two gateway replicas.
func stores(t *testing.T) map[string][2]Store {
	path := filepath.Join(t.TempDir(), "plans.db")
	a, err := OpenSQL(t.Context(), "sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := OpenSQL(t.Context(), "sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	// The same tests run against an encrypted store; both replicas share
	// the key.
	sealedPath := filepath.Join(t.TempDir(), "sealed.db")
	key, _ := ParseEncryptionKey(strings.Repeat("ab", 32))
	sealed := [2]Store{}
	for i := range sealed {
		s, err := OpenSQL(t.Context(), "sqlite", sealedPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Encrypt(key, true); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		sealed[i] = s
	}
	memory := NewMemory()
	out := map[string][2]Store{"memory": {memory, memory}, "sqlite": {a, b}, "sqlite-encrypted": sealed}
	if pg, ok := postgresPair(t); ok {
		out["postgres"] = [2]Store{pg[0], pg[1]}
	}
	return out
}

func TestStoresApprovalAndOnlyOneClaim(t *testing.T) {
	for name, pair := range stores(t) {
		t.Run(name, func(t *testing.T) {
			store, replica := pair[0], pair[1]
			plan, err := store.Create(t.Context(), Plan{Owner: "agent", Hash: "h", NeedsApproval: true, Quorum: 1, Expires: time.Now().Add(time.Minute)})
			if err != nil || plan.State != Planned {
				t.Fatalf("create: %v %s", err, plan.State)
			}
			if _, err := store.Claim(t.Context(), plan.ID, "agent", "h"); err == nil {
				t.Fatal("unapproved plan was claimed")
			}
			if _, err := store.Approve(t.Context(), plan.ID, Reviewer{Subject: "agent"}); !errors.Is(err, ErrSelfReview) {
				t.Fatalf("requester approved their own plan: %v", err)
			}
			if _, err := replica.Approve(t.Context(), plan.ID, Reviewer{Subject: "reviewer"}); err != nil {
				t.Fatal(err)
			}
			if err := store.Reject(t.Context(), plan.ID, Reviewer{Subject: "reviewer"}); err == nil {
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
			if err := store.Complete(t.Context(), plan.ID, Unknown, "", nil); err != nil {
				t.Fatal(err)
			}
			if err := store.Complete(t.Context(), plan.ID, Succeeded, "1", nil); err == nil {
				t.Fatal("unknown outcome was overwritten without reconciliation")
			}
			unknown, _ := replica.List(t.Context(), Filter{State: Unknown, Limit: 10})
			if len(unknown) != 1 {
				t.Fatalf("unknown plan not listed: %v", unknown)
			}
			if err := replica.Resolve(t.Context(), plan.ID, Succeeded, "77"); err != nil {
				t.Fatal(err)
			}
			if got, _ := store.Get(t.Context(), plan.ID); got.State != Succeeded || got.ExecutionID != "77" {
				t.Fatalf("resolution not stored: %+v", got)
			}
		})
	}
}

func TestStoresRejectExpireBreakGlass(t *testing.T) {
	for name, pair := range stores(t) {
		t.Run(name, func(t *testing.T) {
			store := pair[0]
			rejected, _ := store.Create(t.Context(), Plan{Owner: "agent", Hash: "h", NeedsApproval: true, Expires: time.Now().Add(time.Minute)})
			if err := store.Reject(t.Context(), rejected.ID, Reviewer{Subject: "reviewer"}); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Claim(t.Context(), rejected.ID, "agent", "h"); err == nil {
				t.Fatal("rejected plan was claimed")
			}
			expired, _ := store.Create(t.Context(), Plan{Owner: "agent", Hash: "h", Expires: time.Now().Add(-time.Second)})
			if _, err := store.Claim(t.Context(), expired.ID, "agent", "h"); err == nil {
				t.Fatal("expired plan was claimed")
			}
			urgent, _ := store.Create(t.Context(), Plan{Owner: "agent", Hash: "h", NeedsApproval: true, Quorum: 3, Expires: time.Now().Add(time.Minute)})
			if _, err := store.BreakGlass(t.Context(), urgent.ID, Reviewer{Subject: "oncall"}, ""); err == nil {
				t.Fatal("break-glass without a reason")
			}
			plan, err := store.BreakGlass(t.Context(), urgent.ID, Reviewer{Subject: "oncall"}, "SEV1 outage")
			if err != nil || plan.State != Approved || !plan.BreakGlass {
				t.Fatalf("break-glass failed: %v %+v", err, plan)
			}
		})
	}
}

func TestHashBindsArgumentsTargetAndPolicy(t *testing.T) {
	base, _ := Hash("awx.deploy", map[string]any{"release": "v1"}, "fp", "policy.v1")
	for _, other := range [][4]any{
		{"awx.deploy", map[string]any{"release": "v2"}, "fp", "policy.v1"},
		{"awx.deploy", map[string]any{"release": "v1"}, "fp2", "policy.v1"},
		{"awx.deploy", map[string]any{"release": "v1"}, "fp", "policy.v2"},
	} {
		got, _ := Hash(other[0].(string), other[1].(map[string]any), other[2].(string), other[3].(string))
		if got == base {
			t.Fatalf("hash ignored a change: %v", other)
		}
	}
}

func TestNotificationsAndReconciler(t *testing.T) {
	received := make(chan map[string]any, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.UnmarshalRead(r.Body, &body)
		received <- body
	}))
	defer server.Close()
	store := Notifying{Store: NewMemory(), Notifiers: []Notifier{Webhook{Kind: "feishu", URL: server.URL}}, ReviewURL: "https://gate.example/approvals"}
	plan, err := store.Create(t.Context(), Plan{Owner: "agent", Tool: "k8s.scale", NeedsApproval: true, Hash: "h", Expires: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case body := <-received:
		if body["msg_type"] != "interactive" {
			t.Fatalf("unexpected feishu payload %v", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no approval notification")
	}
	if _, err := store.BreakGlass(t.Context(), plan.ID, Reviewer{Subject: "oncall"}, "outage"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("no break-glass notification")
	}
	if _, err := store.Claim(t.Context(), plan.ID, "agent", "h"); err != nil {
		t.Fatal(err)
	}
	_ = store.Complete(t.Context(), plan.ID, Unknown, "job-9", nil)
	r := Reconciler{Store: store, Status: func(_ context.Context, p Plan) (State, error) {
		if p.ExecutionID != "job-9" {
			return "", errors.New("unexpected")
		}
		return Failed, nil
	}, Logger: discard()}
	r.Once(t.Context())
	if got, _ := store.Get(t.Context(), plan.ID); got.State != Failed {
		t.Fatalf("reconciler did not settle plan: %s", got.State)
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
				p, err := store.Create(t.Context(), Plan{Owner: "agent", Tool: "t", Hash: "h", Expires: time.Now().Add(time.Hour), NeedsApproval: true, Quorum: 1, Args: map[string]any{"i": i}})
				if err != nil {
					t.Fatal(err)
				}
				ids = append(ids, p.ID)
			}
			plans, err := store.List(t.Context(), Filter{Limit: 200})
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
		store := NewMemory()
		var unknown string
		for i := range capacity {
			p, err := store.Create(t.Context(), Plan{Owner: "agent", Hash: "h", Expires: time.Now().Add(10 * time.Minute)})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Claim(t.Context(), p.ID, "agent", "h"); err != nil {
				t.Fatal(err)
			}
			state := Succeeded
			if i == 0 {
				state, unknown = Unknown, p.ID
			}
			if err := store.Complete(t.Context(), p.ID, state, "", nil); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := store.Create(t.Context(), Plan{Owner: "agent", Hash: "h", Expires: time.Now().Add(10 * time.Minute)}); err == nil {
			t.Fatal("store grew past its capacity")
		}
		time.Sleep(25 * time.Hour)
		if _, err := store.Create(t.Context(), Plan{Owner: "agent", Hash: "h", Expires: time.Now().Add(10 * time.Minute)}); err != nil {
			t.Fatalf("finished plans were not recycled: %v", err)
		}
		if p, err := store.Get(t.Context(), unknown); err != nil || p.State != Unknown {
			t.Fatalf("unreconciled plan dropped: %v %v", p.State, err)
		}
	})
}
