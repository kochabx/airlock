package approval

import (
	"context"
	"errors"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/storage/planstore"
	"path/filepath"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

func jitCall(subject, env, namespace string) *broker.Call {
	return &broker.Call{
		Principal: broker.Principal{Subject: subject, Environment: env},
		Binding:   broker.BindingMeta{Name: "k8s.scale", Access: broker.AccessWrite, Connector: "k8s-prod"},
		Facts:     map[string]any{"k8s": map[string]any{"namespace": namespace}},
		Decision:  broker.Decision{Kind: broker.DecisionRequireApproval, Obligations: broker.Obligations{ApproverRoles: []string{"sre"}}},
	}
}

func grantStores(t *testing.T) map[string]plans.GrantStore {
	sqlite, err := openTestSQL(t, "sqlite", filepath.Join(t.TempDir(), "plans.db"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]plans.GrantStore{"memory": planstore.NewMemory(), "sqlite": sqlite}
	if pg, ok := postgresPair(t); ok {
		out["postgres"] = pg[0]
	}
	return out
}

func TestJITWindowLifecycle(t *testing.T) {
	for name, store := range grantStores(t) {
		t.Run(name, func(t *testing.T) {
			key := []byte("12345678901234567890")
			desk := GrantDesk{
				Store: store, TOTP: &TOTP{Lookup: func(_ context.Context, subject string) ([]byte, error) {
					return map[string][]byte{"bob": key}[subject], nil
				}, Replay: &MemoryReplay{}},
				Options: openOptions,
			}
			alice := broker.Principal{Subject: "alice", Roles: []string{"sre"}}
			bob := broker.Principal{Subject: "bob", Roles: []string{"sre"}, SystemRoles: []string{iam.RoleApprover}}
			bot := broker.Principal{Subject: "sre-bot"}
			request := broker.GrantRequest{Environment: "production", Scopes: map[string][]string{"namespace": {"orders"}}, TTLSeconds: 3600, Reason: "INC-42"}

			for name, bad := range map[string]broker.GrantRequest{
				"no scope":  {Environment: "production", TTLSeconds: 3600, Reason: "x"},
				"no reason": {Environment: "production", Scopes: map[string][]string{"namespace": {"orders"}}, TTLSeconds: 3600},
				"ttl long":  {Environment: "production", Scopes: map[string][]string{"namespace": {"orders"}}, TTLSeconds: 5 * 3600, Reason: "x"},
			} {
				if _, err := desk.RequestGrant(t.Context(), bad, bot); err == nil {
					t.Errorf("%s accepted", name)
				}
			}
			// The window is the requester's own, whoever asks.
			id, err := desk.RequestGrant(t.Context(), request, bot)
			if err != nil {
				t.Fatal(err)
			}
			middleware := JIT(store, nil)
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
			if mine, _ := desk.MyGrants(t.Context(), bob); len(mine) != 1 || mine[0].Subject != "bob" {
				t.Fatalf("own windows: %+v", mine)
			}
			if err := desk.ApproveGrant(t.Context(), self, bob, TOTPCode(key, time.Now().Unix()/30-1)); !errors.Is(err, broker.ErrReviewDenied) {
				t.Fatalf("requester approved own window: %v", err)
			}
			if err := desk.ApproveGrant(t.Context(), id, bob, code); err != nil {
				t.Fatal(err)
			}
			if !waived(jitCall("sre-bot", "production", "orders")) {
				t.Fatal("active window did not waive approval")
			}
			restricted := jitCall(bot.Subject, "production", "orders")
			restricted.Access = broker.AccessWrite
			verify := JIT(store, []string{bot.Subject})(func(_ context.Context, call *broker.Call) (*broker.Result, error) {
				if call.Decision.Kind != broker.DecisionRequireApproval || call.JITGrant != "" ||
					len(call.Decision.Obligations.ApproverRoles) != 1 {
					t.Fatalf("shared account bypassed review or lost reviewer policy: %+v", call)
				}
				return nil, nil
			})
			if _, err := verify(t.Context(), restricted); err != nil {
				t.Fatal(err)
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
			if len(list) != 2 || list[1].State != string(plans.GrantActive) {
				t.Fatalf("list %+v", list)
			}
			if err := desk.RevokeGrant(t.Context(), id, alice); !errors.Is(err, broker.ErrReviewDenied) {
				t.Fatalf("revoke without approver role: %v", err)
			}
			if err := desk.RevokeGrant(t.Context(), id, bob); err != nil {
				t.Fatal(err)
			}
			if waived(jitCall("sre-bot", "production", "orders")) {
				t.Fatal("revoked window still waives approval")
			}
			if err := desk.RevokeGrant(t.Context(), id, bob); !errors.Is(err, broker.ErrPlanConflict) {
				t.Fatalf("double revoke: %v", err)
			}
			// A requester withdraws only its own windows.
			if err := desk.WithdrawGrant(t.Context(), self, bot); !errors.Is(err, broker.ErrPlanNotFound) {
				t.Fatalf("withdrew someone else's window: %v", err)
			}
			if err := desk.WithdrawGrant(t.Context(), self, bob); err != nil {
				t.Fatalf("withdraw own window: %v", err)
			}
			// An expired window ends by itself.
			g, _ := store.UpdateGrant(t.Context(), self, func(g *plans.Grant) error {
				g.State, g.Expires = plans.GrantActive, time.Now().Add(-time.Second)
				return nil
			})
			if g.Covers(jitCall("bob", "production", "orders"), time.Now()) {
				t.Fatal("expired window covers calls")
			}
		})
	}
}

func TestJITServerScope(t *testing.T) {
	g := plans.Grant{State: plans.GrantActive, Subject: "sre-bot", Environment: "production", Upstreams: []string{"k8s-prod"}, Expires: time.Now().Add(time.Hour)}
	call := jitCall("sre-bot", "production", "")
	if !g.Covers(call, time.Now()) {
		t.Fatal("server scope not matched")
	}
	call.Facts["route"] = map[string]any{"upstream": "k8s-dev", "environment": "production"}
	if g.Covers(call, time.Now()) {
		t.Fatal("routed call to another server matched")
	}
}

// openOptions offers production and staging, the k8s-prod upstream and any
// namespace.
func openOptions(broker.Principal) broker.GrantOptions {
	return broker.GrantOptions{
		Environments: []string{"production", "staging"}, Upstreams: []string{"k8s-prod"},
		Scopes: map[string]broker.ScopeGrantOptions{"namespace": {Values: []string{"orders"}, Open: true}}, MaxTTLSeconds: 14400,
	}
}

func TestJITRequestStaysWithinOptions(t *testing.T) {
	limited := func(broker.Principal) broker.GrantOptions {
		return broker.GrantOptions{Environments: []string{"staging"}, Upstreams: []string{"k8s-prod"}, Scopes: map[string]broker.ScopeGrantOptions{"namespace": {Values: []string{"orders"}}}}
	}
	upstreamOnly := func(broker.Principal) broker.GrantOptions {
		return broker.GrantOptions{Environments: []string{"staging"}, Upstreams: []string{"k8s-prod"}}
	}
	ok := broker.GrantRequest{Environment: "staging", Scopes: map[string][]string{"namespace": {"orders"}}, Upstreams: []string{"k8s-prod"}, TTLSeconds: 600, Reason: "x"}
	dev := broker.Principal{Subject: "dev"}
	for name, c := range map[string]struct {
		options func(broker.Principal) broker.GrantOptions
		change  func(*broker.GrantRequest)
		ok      bool
	}{
		"within options":       {limited, func(*broker.GrantRequest) {}, true},
		"other environment":    {limited, func(r *broker.GrantRequest) { r.Environment = "production" }, false},
		"other upstream":       {limited, func(r *broker.GrantRequest) { r.Upstreams = []string{"db"} }, false},
		"other namespace":      {limited, func(r *broker.GrantRequest) { r.Scopes = map[string][]string{"namespace": {"payments"}} }, false},
		"open namespace":       {openOptions, func(r *broker.GrantRequest) { r.Scopes = map[string][]string{"namespace": {"payments"}} }, true},
		"invalid namespace":    {openOptions, func(r *broker.GrantRequest) { r.Scopes = map[string][]string{"namespace": {"Kube_System"}} }, false},
		"no options":           {nil, func(*broker.GrantRequest) {}, false},
		"no scope tools":       {upstreamOnly, func(*broker.GrantRequest) {}, false},
		"upstreams only":       {upstreamOnly, func(r *broker.GrantRequest) { r.Scopes = nil }, true},
		"ttl over the options": {openOptions, func(r *broker.GrantRequest) { r.Environment, r.TTLSeconds = "production", 20000 }, false},
	} {
		desk := GrantDesk{Store: planstore.NewMemory(), Options: c.options}
		request := ok
		c.change(&request)
		id, err := desk.RequestGrant(t.Context(), request, dev)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
			continue
		}
		if err == nil {
			if g, _ := desk.Store.GetGrant(t.Context(), id); g.Subject != "dev" || g.RequestedBy != "dev" {
				t.Errorf("%s: window not bound to the requester: %+v", name, g)
			}
		}
	}
}
