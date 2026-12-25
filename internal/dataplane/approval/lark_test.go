package approval

import (
	"context"
	"encoding/json/v2"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"

	"github.com/kochabx/airlock/internal/storage/memstore"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher/callback"
)

type fakeLark struct {
	mu      sync.Mutex
	sent    []string
	patches map[string][]string
}

func (f *fakeLark) Send(_ context.Context, idType, id, key, card string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, card)
	return "om_" + key, nil
}

func (f *fakeLark) Patch(_ context.Context, messageID, card string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.patches == nil {
		f.patches = map[string][]string{}
	}
	f.patches[messageID] = append(f.patches[messageID], card)
	return nil
}

func (f *fakeLark) lastPatch(id string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := f.patches[id]
	if len(list) == 0 {
		return nil
	}
	var card map[string]any
	_ = json.Unmarshal([]byte(list[len(list)-1]), &card)
	return card
}

func TestLarkBaseURL(t *testing.T) {
	for domain, want := range map[string]string{"": "https://open.feishu.cn", "feishu": "https://open.feishu.cn", "lark": "https://open.larksuite.com", "https://open.example.internal/": "https://open.example.internal"} {
		if got, err := LarkBaseURL(domain); err != nil || got != want {
			t.Errorf("%q: %s %v", domain, got, err)
		}
	}
	for _, bad := range []string{"http://open.example.internal", "larksuite", "https://u:p@x.example", "https://x.example/path"} {
		if _, err := LarkBaseURL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLarkCardStructure(t *testing.T) {
	plan := plans.Plan{ID: "0190c1a2-0000-7000-8000-000000000001", Tool: "k8s.scale", Impact: "Scale orders", Owner: "sre-bot", Quorum: 2, State: plans.Planned,
		Args: map[string]any{"password": "hunter2"}, Expires: time.Unix(1764633600, 0)}
	raw, _ := json.Marshal(LarkCard(plan))
	text := string(raw)
	var card map[string]any
	_ = json.Unmarshal(raw, &card)
	if card["schema"] != "2.0" || card["header"].(map[string]any)["template"] != "orange" {
		t.Fatalf("card head: %s", text)
	}
	for _, want := range []string{`"tag":"form"`, `"name":"totpCode"`, `"form_action_type":"submit"`, `"action":"approve"`, `"action":"reject"`, plan.ID, "k8s.scale", "Scale orders", "0/2"} {
		if !strings.Contains(text, want) {
			t.Errorf("card lacks %s: %s", want, text)
		}
	}
	if strings.Contains(text, "hunter2") || strings.Contains(text, "password") {
		t.Fatalf("card leaks tool arguments: %s", text)
	}
	// The reject button sits outside the form.
	elements := card["body"].(map[string]any)["elements"].([]any)
	if last := elements[len(elements)-1].(map[string]any); last["tag"] != "button" || last["name"] != "reject" {
		t.Fatalf("reject button not outside the form: %v", last)
	}
	plan.State, plan.Result = plans.Succeeded, map[string]any{"replicas": 3}
	done, _ := json.Marshal(LarkCard(plan))
	if strings.Contains(string(done), `"form"`) || !strings.Contains(string(done), `"green"`) || !strings.Contains(string(done), "replicas") {
		t.Fatalf("final card: %s", done)
	}
}

type larkRig struct {
	lark    *Lark
	api     *fakeLark
	store   plans.Store
	trail   *strings.Builder
	key     []byte
	execute atomic.Int32
}

func newLarkRig(t *testing.T, quorum int) (*larkRig, plans.Plan) {
	t.Helper()
	r := &larkRig{api: &fakeLark{}, trail: &strings.Builder{}, key: []byte("12345678901234567890")}
	r.lark = &Lark{API: r.api, ReceiveIDType: "chat_id", ReceiveID: "oc_1",
		Lookup: func(_ context.Context, openID string) (plans.Reviewer, bool) {
			reviewer, ok := map[string]plans.Reviewer{
				"ou_alice": {Subject: "alice", SystemRoles: []string{iam.RoleApprover, "sre"}},
				"ou_bob":   {Subject: "bob", SystemRoles: []string{iam.RoleApprover, "sre"}},
				// carol is registered but holds no approver role.
				"ou_carol": {Subject: "carol", SystemRoles: []string{"sre"}},
			}[openID]
			return reviewer, ok
		},
		Audit: &audit.JSONL{Writer: lockedWriter{b: r.trail}}}
	r.store = Notifying{Store: memstore.NewPlanStore(), Notifiers: []Notifier{r.lark}}
	r.lark.Store = r.store
	totp := &TOTP{Lookup: func(_ context.Context, subject string) ([]byte, error) {
		return map[string][]byte{"alice": r.key, "bob": r.key, "carol": r.key}[subject], nil
	}, Replay: &MemoryReplay{}}
	r.lark.Desk = Desk{Store: r.store, TOTP: totp, OnApproved: func(context.Context, string) { r.execute.Add(1) }}
	plan, err := r.store.Create(t.Context(), plans.Plan{Owner: "sre-bot", Tool: "k8s.scale", Impact: "Scale orders", NeedsApproval: true, Quorum: quorum, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { p, _ := r.store.Get(t.Context(), plan.ID); return p.LarkMessageID != "" })
	return r, plan
}

type lockedWriter struct{ b *strings.Builder }

var trailMu sync.Mutex

func (w lockedWriter) Write(p []byte) (int, error) {
	trailMu.Lock()
	defer trailMu.Unlock()
	return w.b.Write(p)
}

func (r *larkRig) trailText() string {
	trailMu.Lock()
	defer trailMu.Unlock()
	return r.trail.String()
}

func eventually(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func click(openID, action, planID, code string) *callback.CardActionTriggerEvent {
	return &callback.CardActionTriggerEvent{Event: &callback.CardActionTriggerRequest{
		Operator: &callback.Operator{OpenID: openID},
		Action:   &callback.CallBackAction{Value: map[string]any{"action": action, "planId": planID}, FormValue: map[string]any{"totpCode": code}},
	}}
}

func TestLarkCardActions(t *testing.T) {
	r, plan := newLarkRig(t, 1)
	if len(r.api.sent) != 1 || !strings.Contains(r.api.sent[0], `"totpCode"`) ||
		!strings.Contains(r.api.sent[0], "请输入身份验证器中的 6 位动态验证码") ||
		!strings.Contains(r.api.sent[0], "审批申请") {
		t.Fatalf("approval card not sent: %v", r.api.sent)
	}
	code := TOTPCode(r.key, time.Now().Unix()/30)

	resp, _ := r.lark.HandleCardAction(t.Context(), click("ou_mallory", "approve", plan.ID, code))
	if resp.Toast.Type != "error" || !strings.Contains(r.trailText(), "reviewer_unregistered") {
		t.Fatalf("unregistered operator: %+v", resp.Toast)
	}
	// A registered user without the approver role cannot approve or reject
	// from the card, and the attempt must not consume their TOTP code.
	resp, _ = r.lark.HandleCardAction(t.Context(), click("ou_carol", "approve", plan.ID, code))
	if resp.Toast.Type != "error" || !strings.Contains(resp.Toast.Content, "没有权限审批") {
		t.Fatalf("non-approver approved from card: %+v", resp.Toast)
	}
	resp, _ = r.lark.HandleCardAction(t.Context(), click("ou_carol", "reject", plan.ID, ""))
	if resp.Toast.Type != "error" {
		t.Fatalf("non-approver rejected from card: %+v", resp.Toast)
	}
	resp, _ = r.lark.HandleCardAction(t.Context(), click("ou_alice", "approve", plan.ID, "000000"))
	if resp.Toast.Type != "error" || !strings.Contains(resp.Toast.Content, "动态验证码") || !strings.Contains(r.trailText(), "totp_rejected") {
		t.Fatalf("wrong TOTP: %+v", resp.Toast)
	}
	if got, _ := r.store.Get(t.Context(), plan.ID); got.State != plans.Planned {
		t.Fatalf("failed clicks changed the plan: %s", got.State)
	}
	resp, _ = r.lark.HandleCardAction(t.Context(), click("ou_alice", "approve", plan.ID, code))
	if resp.Toast.Type != "success" || resp.Card == nil {
		t.Fatalf("valid approval: %+v", resp)
	}
	if raw, _ := json.Marshal(resp.Card.Data); strings.Contains(string(raw), `"form"`) {
		t.Fatalf("decided card still has the form: %s", raw)
	}
	// A second click (another replica, double tap) cannot approve or run it again.
	resp, _ = r.lark.HandleCardAction(t.Context(), click("ou_bob", "approve", plan.ID, code))
	if resp.Toast.Type == "success" {
		t.Fatal("second approval accepted")
	}
	if n := r.execute.Load(); n != 1 {
		t.Fatalf("execution started %d times", n)
	}
	// Terminal states update the same card in place.
	if _, err := r.store.Claim(t.Context(), plan.ID, "sre-bot", plan.Hash); err != nil {
		t.Fatal(err)
	}
	if err := r.store.Complete(t.Context(), plan.ID, plans.Succeeded, "op-1", map[string]any{"replicas": 3}); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool {
		card := r.api.lastPatch("om_" + plan.ID)
		return card != nil && card["header"].(map[string]any)["template"] == "green"
	})
	if len(r.api.sent) != 1 {
		t.Fatalf("a terminal state posted a new card: %d", len(r.api.sent))
	}
}

func TestLarkReject(t *testing.T) {
	r, plan := newLarkRig(t, 2)
	resp, _ := r.lark.HandleCardAction(t.Context(), click("ou_bob", "reject", plan.ID, ""))
	if resp.Toast.Type != "success" || resp.Toast.Content != "计划已拒绝。" {
		t.Fatalf("reject: %+v", resp.Toast)
	}
	if got, _ := r.store.Get(t.Context(), plan.ID); got.State != plans.Rejected {
		t.Fatalf("state %s", got.State)
	}
	eventually(t, func() bool {
		card := r.api.lastPatch("om_" + plan.ID)
		return card != nil && card["header"].(map[string]any)["template"] == "grey"
	})
	if r.execute.Load() != 0 {
		t.Fatal("rejected plan executed")
	}
	if resp, _ := r.lark.HandleCardAction(t.Context(), click("ou_bob", "drop_table", plan.ID, "")); resp.Toast.Type != "error" {
		t.Fatal("unknown action accepted")
	}
}
