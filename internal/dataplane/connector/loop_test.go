package connector

import (
	"context"
	"errors"
	"github.com/kochabx/airlock/internal/storage/redisstore"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/redis/go-redis/v9"
)

func loopCall(session string, args map[string]any) *broker.Call {
	return &broker.Call{Principal: broker.Principal{Subject: "bot", SessionID: session}, Binding: broker.BindingMeta{Name: "k8s.pods_get"}, Args: args}
}

func loopReason(err error) string {
	var r *broker.Rejection
	if errors.As(err, &r) && r.Outcome == loopOutcome {
		return r.Reason
	}
	return ""
}

func TestLoopGuardRepeatedFailure(t *testing.T) {
	for name, counter := range map[string]broker.Counter{
		"memory": &MemoryCounter{},
		"redis":  redisstore.Counter{Client: redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()}), Prefix: "airlock:"},
	} {
		t.Run(name, func(t *testing.T) {
			fail := true
			downstream := 0
			handler := LoopGuard(counter, LoopLimits{RepeatFailureLimit: 3})(func(context.Context, *broker.Call) (*broker.Result, error) {
				downstream++
				if fail {
					return nil, broker.Deny("downstream_error", "", "pod not found")
				}
				return &broker.Result{}, nil
			})
			bad := map[string]any{"namespace": "orders", "name": "web-1"}
			// Same arguments with keys in another order are the same call.
			reordered := map[string]any{"name": "web-1", "namespace": "orders"}
			for i := range 3 {
				if _, err := handler(t.Context(), loopCall("s1", bad)); loopReason(err) != "" {
					t.Fatalf("attempt %d blocked early: %v", i+1, err)
				}
			}
			if _, err := handler(t.Context(), loopCall("s1", reordered)); loopReason(err) != reasonRepeatedErr {
				t.Fatalf("4th identical failure not blocked: %v", err)
			}
			if downstream != 3 {
				t.Fatalf("blocked call reached the downstream: %d", downstream)
			}
			// Different arguments (normal troubleshooting) and other sessions go through.
			if _, err := handler(t.Context(), loopCall("s1", map[string]any{"namespace": "orders", "name": "web-2"})); loopReason(err) != "" {
				t.Fatalf("different arguments blocked: %v", err)
			}
			if _, err := handler(t.Context(), loopCall("s2", bad)); loopReason(err) != "" {
				t.Fatalf("another session blocked: %v", err)
			}
			// A success resets the streak.
			fail = false
			other := map[string]any{"namespace": "orders", "name": "web-3"}
			handler(t.Context(), loopCall("s3", other))
			fail = true
			handler(t.Context(), loopCall("s3", other))
			handler(t.Context(), loopCall("s3", other))
			fail = false
			if _, err := handler(t.Context(), loopCall("s3", other)); err != nil {
				t.Fatalf("2 failures blocked: %v", err)
			}
			fail = true
			for range 2 {
				handler(t.Context(), loopCall("s3", other))
			}
			if _, err := handler(t.Context(), loopCall("s3", other)); loopReason(err) != "" {
				t.Fatalf("streak not reset by success: %v", err)
			}
		})
	}
}

func TestLoopGuardSessionBudget(t *testing.T) {
	handler := LoopGuard(&MemoryCounter{}, LoopLimits{MaxCallsPerSession: 3})(func(context.Context, *broker.Call) (*broker.Result, error) {
		return &broker.Result{}, nil
	})
	for i := range 3 {
		if _, err := handler(t.Context(), loopCall("s1", map[string]any{"i": i})); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := handler(t.Context(), loopCall("s1", nil)); loopReason(err) != reasonBudget {
		t.Fatalf("budget not enforced: %v", err)
	}
	if _, err := handler(t.Context(), loopCall("s2", nil)); err != nil {
		t.Fatalf("budget leaked across sessions: %v", err)
	}
	ephemeral := loopCall("bot/request-1", nil)
	ephemeral.Principal.EphemeralSession = true
	for range 5 {
		if _, err := handler(t.Context(), ephemeral); err != nil {
			t.Fatalf("one-request sessions have no budget: %v", err)
		}
	}
	explained := broker.Explain(nil, broker.Deny(loopOutcome, reasonBudget, "session call budget exhausted"))
	if explained.Code != "session_budget_exceeded" || explained.Retryable {
		t.Fatalf("explanation %+v", explained)
	}
}

// TestLoopGuardFailsClosed: a broken counter rejects instead of letting a
// loop run unbounded.
func TestLoopGuardFailsClosed(t *testing.T) {
	server := miniredis.RunT(t)
	counter := redisstore.Counter{Client: redis.NewClient(&redis.Options{Addr: server.Addr(), MaxRetries: -1}), Prefix: "airlock:"}
	server.Close()
	handler := LoopGuard(counter, LoopLimits{RepeatFailureLimit: 2})(func(context.Context, *broker.Call) (*broker.Result, error) {
		t.Fatal("call passed a broken loop guard")
		return nil, nil
	})
	if _, err := handler(t.Context(), loopCall("s1", nil)); loopReason(err) != "loop_guard_unavailable" {
		t.Fatalf("err = %v", err)
	}
}

// TestLoopGuardBeforeExportsDecode: when LoopGuard runs before exports.Middleware,
// Binding.Name and Args are still empty; it must fall back to call.Name and
// call.RawArgs (canonicalizing JSON objects and hashing malformed raw bytes).
func TestLoopGuardBeforeExportsDecode(t *testing.T) {
	handler := LoopGuard(&MemoryCounter{}, LoopLimits{RepeatFailureLimit: 2})(func(context.Context, *broker.Call) (*broker.Result, error) {
		return nil, broker.Deny(broker.OutcomeRejected, "invalid_arguments", "unexpected property")
	})
	rawCall := func(raw []byte) *broker.Call {
		return &broker.Call{
			Principal: broker.Principal{Subject: "bot", SessionID: "s1"},
			Name:      "k8s.pods_list",
			RawArgs:   raw,
		}
	}
	if _, err := handler(t.Context(), rawCall([]byte(`{"b":1,"a":2}`))); loopReason(err) != "" {
		t.Fatalf("1st attempt blocked early: %v", err)
	}
	if _, err := handler(t.Context(), rawCall([]byte(`{"a":2,"b":1}`))); loopReason(err) != "" {
		t.Fatalf("2nd attempt blocked early: %v", err)
	}
	if _, err := handler(t.Context(), rawCall([]byte(`{"b":1,"a":2}`))); loopReason(err) != reasonRepeatedErr {
		t.Fatalf("3rd identical raw JSON call not blocked: %v", err)
	}
	// Malformed RawArgs are also tracked by raw bytes.
	for range 2 {
		if _, err := handler(t.Context(), rawCall([]byte(`{not-json`))); loopReason(err) != "" {
			t.Fatalf("malformed attempt blocked early: %v", err)
		}
	}
	if _, err := handler(t.Context(), rawCall([]byte(`{not-json`))); loopReason(err) != reasonRepeatedErr {
		t.Fatalf("3rd identical malformed call not blocked: %v", err)
	}
}
