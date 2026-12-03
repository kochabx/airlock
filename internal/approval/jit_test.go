package approval

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"airlock/internal/broker"
)

func jitCall(subject, env, namespace string) *broker.Call {
	return &broker.Call{
		Principal: broker.Principal{Subject: subject, Environment: env},
		Binding:   broker.BindingMeta{Name: "k8s.scale", Risk: broker.RiskWrite, Connector: "k8s-prod"},
		Facts:     map[string]any{"k8s": map[string]any{"namespace": namespace}},
		Decision:  broker.Decision{Kind: broker.DecisionRequireApproval, Obligations: broker.Obligations{ApproverRoles: []string{"sre"}}},
	}
}

func grantStores(t *testing.T) map[string]GrantStore {
	sqlite, err := OpenSQL(t.Context(), "sqlite", filepath.Join(t.TempDir(), "plans.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlite.Close() })
	return map[string]GrantStore{"memory": NewMemory(), "sqlite": sqlite}
}

func TestJITWindowLifecycle(t *testing.T) {
	for name, store := range grantStores(t) {
		t.Run(name, func(t *testing.T) {
			key := []byte("12345678901234567890")
			desk := GrantDesk{Store: store, TOTP: &TOTP{Secrets: map[string][]byte{"bob": key}, Require: true, Replay: &MemoryReplay{}}}
			alice := broker.Principal{Subject: "alice", Roles: []string{"sre"}}
			bob := broker.Principal{Subject: "bob", Roles: []string{"sre", JITApproverRole}}
			request := broker.GrantRequest{Subject: "sre-bot", Environment: "production", Namespaces: []string{"orders"}, TTLSeconds: 3600, Reason: "INC-42"}

			for name, bad := range map[string]broker.GrantRequest{
				"no scope":  {Subject: "sre-bot", Environment: "production", TTLSeconds: 3600, Reason: "x"},
				"no reason": {Subject: "sre-bot", Environment: "production", Namespaces: []string{"orders"}, TTLSeconds: 3600},
				"ttl long":  {Subject: "sre-bot", Environment: "production", Namespaces: []string{"orders"}, TTLSeconds: 5 * 3600, Reason: "x"},
			} {
				if _, err := desk.RequestGrant(t.Context(), bad, alice); err == nil {
					t.Errorf("%s accepted", name)
				}
			}
			id, err := desk.RequestGrant(t.Context(), request, alice)
			if err != nil {
				t.Fatal(err)
			}
			middleware := JIT(store)
			waived := func(call *broker.Call) bool {
				t.Helper()
				var seen *broker.Call
				_, _ = middleware(func(_ context.Context, c *broker.Call) (*broker.Result, error) { seen = c; return nil, nil })(t.Context(), call)
				return seen.Decision.Kind == broker.DecisionAllow && seen.Decision.Obligations.RecordForensics && seen.JITGrant == id && len(seen.Decision.Obligations.ApproverRoles) == 0
			}
			if waived(jitCall("sre-bot", "production", "orders")) {
				t.Fatal("pending window waived approval")
			}
			// Only a second reviewer with the role and a valid TOTP code activates it.
			code := TOTPCode(key, time.Now().Unix()/30)
			if err := desk.ApproveGrant(t.Context(), id, alice, code); !errors.Is(err, broker.ErrReviewDenied) {
				t.Fatalf("approver without role: %v", err)
			}
			if err := desk.ApproveGrant(t.Context(), id, bob, "000000"); !errors.Is(err, broker.ErrTOTPInvalid) {
				t.Fatalf("wrong TOTP: %v", err)
			}
			self, _ := desk.RequestGrant(t.Context(), request, bob)
			if err := desk.ApproveGrant(t.Context(), self, bob, TOTPCode(key, time.Now().Unix()/30-1)); !errors.Is(err, broker.ErrReviewDenied) {
				t.Fatalf("requester approved own window: %v", err)
			}
			if err := desk.ApproveGrant(t.Context(), id, bob, code); err != nil {
				t.Fatal(err)
			}
			if !waived(jitCall("sre-bot", "production", "orders")) {
				t.Fatal("active window did not waive approval")
			}
			for name, call := range map[string]*broker.Call{
				"other subject":   jitCall("other-bot", "production", "orders"),
				"other env":       jitCall("sre-bot", "staging", "orders"),
				"other namespace": jitCall("sre-bot", "production", "payments"),
			} {
				if waived(call) {
					t.Errorf("%s waived", name)
				}
			}
			quorum := jitCall("sre-bot", "production", "orders")
			quorum.Decision.Obligations.ApprovalQuorum = 2
			if waived(quorum) {
				t.Fatal("window lifted a two-person quorum")
			}
			denied := jitCall("sre-bot", "production", "orders")
			denied.Decision.Kind = broker.DecisionDeny
			if waived(denied) {
				t.Fatal("window lifted a denial")
			}
			list, _ := desk.ListGrants(t.Context())
			if len(list) != 2 || list[1].(Grant).State != GrantActive {
				t.Fatalf("list %+v", list)
			}
			if err := desk.RevokeGrant(t.Context(), id, alice); err != nil {
				t.Fatal(err)
			}
			if waived(jitCall("sre-bot", "production", "orders")) {
				t.Fatal("revoked window still waives approval")
			}
			if err := desk.RevokeGrant(t.Context(), id, alice); !errors.Is(err, broker.ErrPlanConflict) {
				t.Fatalf("double revoke: %v", err)
			}
			// An expired window ends by itself.
			g, _ := store.UpdateGrant(self, func(g *Grant) error { g.State, g.Expires = GrantActive, time.Now().Add(-time.Second); return nil })
			if g.Covers(jitCall("sre-bot", "production", "orders"), time.Now()) {
				t.Fatal("expired window covers calls")
			}
		})
	}
}

func TestJITServerScope(t *testing.T) {
	g := Grant{State: GrantActive, Subject: "sre-bot", Environment: "production", Upstreams: []string{"k8s-prod"}, Expires: time.Now().Add(time.Hour)}
	call := jitCall("sre-bot", "production", "")
	if !g.Covers(call, time.Now()) {
		t.Fatal("server scope not matched")
	}
	call.Facts["route"] = map[string]any{"upstream": "k8s-dev", "environment": "production"}
	if g.Covers(call, time.Now()) {
		t.Fatal("routed call to another server matched")
	}
}
