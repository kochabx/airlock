package approval

import (
	"context"
	"encoding/json/v2"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"

	"github.com/kochabx/airlock/internal/storage/memstore"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// recorder receives every event (it does not filter).
type recorder struct {
	mu      sync.Mutex
	notices []Notice
}

func (r *recorder) Notify(_ context.Context, n Notice) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.notices = append(r.notices, n)
	return nil
}

func (r *recorder) events(t *testing.T, want int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r.mu.Lock()
		n := len(r.notices)
		r.mu.Unlock()
		if n >= want || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, n := range r.notices {
		out = append(out, n.Event+":"+n.PlanID[:8])
	}
	return out
}

func TestLifecycleNotifications(t *testing.T) {
	rec := &recorder{}
	store := Notifying{Store: memstore.NewPlanStore(), Notifiers: []Notifier{rec}, Logger: discard()}
	secret := map[string]any{"password": "hunter2-arg"}
	plan, _ := store.Create(t.Context(), plans.Plan{Owner: "agent", Tool: "k8s.scale", NeedsApproval: true, Quorum: 2, Hash: "h", Args: secret, Expires: time.Now().Add(time.Minute)})
	if _, err := store.Approve(t.Context(), plan.ID, plans.Reviewer{Subject: "r1", SystemRoles: []string{iam.RoleApprover}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Approve(t.Context(), plan.ID, plans.Reviewer{Subject: "r2", SystemRoles: []string{iam.RoleApprover}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Claim(t.Context(), plan.ID, "agent", "h"); err != nil {
		t.Fatal(err)
	}
	_ = store.Complete(t.Context(), plan.ID, plans.Unknown, "job-1", map[string]any{"output": "secret-result"})
	_ = store.Resolve(t.Context(), plan.ID, plans.Succeeded, "job-1")
	rejected, _ := store.Create(t.Context(), plans.Plan{Owner: "agent", Tool: "k8s.scale", NeedsApproval: true, Hash: "h", Expires: time.Now().Add(time.Minute)})
	_ = store.Reject(t.Context(), rejected.ID, plans.Reviewer{Subject: "r1", SystemRoles: []string{iam.RoleApprover}})
	stale, _ := store.Create(t.Context(), plans.Plan{Owner: "agent", Tool: "k8s.scale", NeedsApproval: true, Hash: "h", Expires: time.Now().Add(-time.Second)})
	if expired, _ := store.Expire(t.Context(), time.Now()); len(expired) != 1 || expired[0].ID != stale.ID {
		t.Fatalf("expiry sweep wrong: %v", expired)
	}
	if again, _ := store.Expire(t.Context(), time.Now()); len(again) != 0 {
		t.Fatal("expired plan reported twice")
	}
	got := rec.events(t, 8)
	short := func(id, event string) string { return event + ":" + id[:8] }
	for _, want := range []string{
		short(plan.ID, EventApprovalRequested), short(plan.ID, EventApproved), short(plan.ID, EventUnknown), short(plan.ID, EventSucceeded),
		short(rejected.ID, EventApprovalRequested), short(rejected.ID, EventRejected),
		short(stale.ID, EventApprovalRequested), short(stale.ID, EventExpired),
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	if len(got) != 8 {
		t.Errorf("one approval of a quorum of two must not announce approval: %v", got)
	}
	rec.mu.Lock()
	raw, _ := json.Marshal(rec.notices)
	rec.mu.Unlock()
	if strings.Contains(string(raw), "hunter2-arg") || strings.Contains(string(raw), "secret-result") {
		t.Fatal("notice carried tool arguments or results")
	}
}

func TestWebhookEventFilter(t *testing.T) {
	if w := (Webhook{}); !w.Wants(EventApprovalRequested) || !w.Wants(EventBreakGlass) || w.Wants(EventSucceeded) {
		t.Fatal("default subscription should cover only reviewer actions")
	}
	if w := (Webhook{Events: []string{EventFailed, EventUnknown}}); w.Wants(EventApprovalRequested) || !w.Wants(EventUnknown) {
		t.Fatal("explicit subscription not honored")
	}
	if p := (Webhook{Kind: "feishu"}).payload(Notice{Event: EventUnknown, Tool: "t"}).(map[string]any); !strings.Contains(p["card"].(map[string]any)["header"].(map[string]any)["title"].(map[string]any)["content"].(string), "UNKNOWN") {
		t.Fatalf("lifecycle title missing: %v", p)
	}
	if p := (Webhook{Kind: "lark"}).payload(Notice{Event: EventUnknown, Tool: "t"}).(map[string]any); !strings.Contains(p["card"].(map[string]any)["header"].(map[string]any)["title"].(map[string]any)["content"].(string), "UNKNOWN") {
		t.Fatalf("lark lifecycle title missing: %v", p)
	}
}

func TestLarkAndTelegramWebhook(t *testing.T) {
	var gotPath string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.UnmarshalRead(r.Body, &gotBody)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	n := Notice{Event: EventApprovalRequested, Tool: "k8s.pods_delete", Impact: "prod"}
	if err := (Webhook{Kind: "lark", URL: srv.URL, Secret: "sec", Client: srv.Client()}).Notify(t.Context(), n); err != nil {
		t.Fatalf("lark notify: %v", err)
	}
	if gotBody["msg_type"] != "interactive" || gotBody["sign"] == "" || gotBody["timestamp"] == "" {
		t.Fatalf("unexpected lark payload: %v", gotBody)
	}

	gotBody = nil
	if err := (Webhook{Kind: "telegram", URL: srv.URL, Secret: "123:abc", ChatID: "-100999", Client: srv.Client()}).Notify(t.Context(), n); err != nil {
		t.Fatalf("telegram notify: %v", err)
	}
	if gotPath != "/bot123:abc/sendMessage" || gotBody["chat_id"] != "-100999" || !strings.Contains(gotBody["text"].(string), "k8s.pods_delete") {
		t.Fatalf("unexpected telegram call path=%q body=%v", gotPath, gotBody)
	}

	// Lark returns HTTP 200 with a JSON error code on signature mismatch.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":19021,"msg":"sign match fail"}`))
	}))
	t.Cleanup(errSrv.Close)
	if err := (Webhook{Kind: "lark", URL: errSrv.URL, Secret: "bad", Client: errSrv.Client()}).Notify(t.Context(), n); err == nil || !strings.Contains(err.Error(), "sign match fail") {
		t.Fatalf("expected lark API error on HTTP 200, got %v", err)
	}
}

// TestExpiryReportedOncePerReplicaSet: two replicas sweep the same SQLite
// store at once; each expired plan is reported by exactly one of them.
func TestExpiryReportedOncePerReplicaSet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plans.db")
	var pair [2]plans.Store
	for i := range pair {
		s, err := openTestSQL(t, "sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		pair[i] = s
	}
	var ids []string
	for range 20 {
		p, err := pair[0].Create(t.Context(), plans.Plan{Owner: "agent", Hash: "h", NeedsApproval: true, Expires: time.Now().Add(-time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, p.ID)
	}
	var mu sync.Mutex
	seen := map[string]int{}
	var wg sync.WaitGroup
	for _, store := range pair {
		for range 3 {
			wg.Go(func() {
				expired, err := store.Expire(t.Context(), time.Now())
				if err != nil {
					t.Error(err)
				}
				mu.Lock()
				defer mu.Unlock()
				for _, p := range expired {
					seen[p.ID]++
				}
			})
		}
	}
	wg.Wait()
	for _, id := range ids {
		if seen[id] != 1 {
			t.Errorf("plan %s reported %d times", id, seen[id])
		}
	}
}
