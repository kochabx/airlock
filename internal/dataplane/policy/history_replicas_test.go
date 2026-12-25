package policy

import (
	"context"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/storage/redisstore"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// TestHistoryBlocksToxicFlowAcrossReplicas: a secret read through replica
// A is in the history replica B's policy sees, so a write after it cannot
// dodge the toxic-flow rule by landing on another replica.
func TestHistoryBlocksToxicFlowAcrossReplicas(t *testing.T) {
	server := miniredis.RunT(t)
	replica := func() broker.Middleware {
		client := redis.NewClient(&redis.Options{Addr: server.Addr()})
		t.Cleanup(func() { _ = client.Close() })
		return (&History{Store: redisstore.Wrap(client).History()}).Middleware()
	}
	var seen map[string]any
	terminal := func(_ context.Context, call *broker.Call) (*broker.Result, error) {
		seen, _ = call.Facts["history"].(map[string]any)
		if call.Binding.Name == "k8s.secrets_get" {
			return &broker.Result{Outcome: "success", RedactionsApplied: 1}, nil
		}
		return &broker.Result{Outcome: "success"}, nil
	}
	a, b := replica()(terminal), replica()(terminal)
	principal := broker.Principal{Subject: "bot", SessionID: "s1"}
	if _, err := a(t.Context(), &broker.Call{Principal: principal, Binding: broker.BindingMeta{Name: "k8s.secrets_get", Access: broker.AccessRead}}); err != nil {
		t.Fatal(err)
	}
	if _, err := b(t.Context(), &broker.Call{Principal: principal, Binding: broker.BindingMeta{Name: "k8s.deploy", Access: broker.AccessWrite}}); err != nil {
		t.Fatal(err)
	}
	calls, _ := seen["calls"].([]any)
	if seen["redacted"] != true || len(calls) != 1 || calls[0].(map[string]any)["tool"] != "k8s.secrets_get" {
		t.Fatalf("replica B did not see A's secret read: %v", seen)
	}
}
