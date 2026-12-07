package policy

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

// TestHistoryRecordsSessionFlows: a session's later calls see its earlier
// ones, value-free, with sticky redaction and injection flags; other
// sessions and principals see nothing.
func TestHistoryRecordsSessionFlows(t *testing.T) {
	h := &History{Size: 2}
	var seen map[string]any
	handler := h.Middleware()(func(_ context.Context, call *broker.Call) (*broker.Result, error) {
		seen, _ = call.Facts["history"].(map[string]any)
		switch call.Binding.Name {
		case "k8s.secrets_get":
			return &broker.Result{Outcome: "success", RedactionsApplied: 2}, nil
		case "k8s.pods_log":
			call.Injection = []string{"instruction_override"}
			return &broker.Result{Outcome: "success"}, nil
		case "k8s.denied":
			return nil, broker.Deny("denied", "policy_denied", "no")
		}
		return &broker.Result{Outcome: "success"}, nil
	})
	run := func(subject, session, tool string, access broker.AccessLevel) map[string]any {
		t.Helper()
		_, _ = handler(t.Context(), &broker.Call{Principal: broker.Principal{Subject: subject, SessionID: session}, Binding: broker.BindingMeta{Name: tool, Access: access}, Args: map[string]any{"name": "db-password"}})
		return seen
	}
	if got := run("bot", "s1", "k8s.pods_list", broker.AccessRead); len(got["calls"].([]any)) != 0 || got["redacted"] != false {
		t.Fatalf("fresh session: %v", got)
	}
	run("bot", "s1", "k8s.secrets_get", broker.AccessRead)
	got := run("bot", "s1", "k8s.denied", broker.AccessWrite)
	calls := got["calls"].([]any)
	if got["redacted"] != true || got["injection"] != false || len(calls) != 2 {
		t.Fatalf("after secret read: %v", got)
	}
	last := calls[1].(map[string]any)
	if last["tool"] != "k8s.secrets_get" || last["redacted"] != true || last["access"] != "read" {
		t.Fatalf("entry: %v", last)
	}
	if containsValue(calls, "db-password") {
		t.Fatal("history leaked an argument value")
	}
	run("bot", "s1", "k8s.pods_log", broker.AccessRead)
	got = run("bot", "s1", "k8s.pods_list", broker.AccessRead)
	calls = got["calls"].([]any)
	// Size 2: the secret read has left the window, the flag stays.
	if len(calls) != 2 || calls[0].(map[string]any)["outcome"] != "denied" || got["redacted"] != true || got["injection"] != true {
		t.Fatalf("window: %v", got)
	}
	if got := run("bot", "s2", "k8s.pods_list", broker.AccessRead); got["redacted"] != false {
		t.Fatalf("history crossed sessions: %v", got)
	}
	if got := run("other", "s1", "k8s.pods_list", broker.AccessRead); got["injection"] != false {
		t.Fatalf("history crossed principals: %v", got)
	}
}

// TestHistoryCannotBeShedBySkippingTheSession: callers without a lasting
// session (stdio, or HTTP without X-Airlock-Session, where every request
// gets a one-shot ID) share one history per subject.
func TestHistoryCannotBeShedBySkippingTheSession(t *testing.T) {
	h := &History{}
	var seen map[string]any
	handler := h.Middleware()(func(_ context.Context, call *broker.Call) (*broker.Result, error) {
		seen, _ = call.Facts["history"].(map[string]any)
		if call.Binding.Name == "k8s.pods_log" {
			call.Injection = []string{"instruction_override"}
		}
		return &broker.Result{Outcome: "success"}, nil
	})
	oneShot := func(subject, tool string) map[string]any {
		_, _ = handler(t.Context(), &broker.Call{Principal: broker.Principal{Subject: subject, SessionID: subject + "/request-" + tool, EphemeralSession: true}, Binding: broker.BindingMeta{Name: tool, Access: broker.AccessRead}})
		return seen
	}
	oneShot("bot", "k8s.pods_log")
	if got := oneShot("bot", "k8s.scale"); got["injection"] != true {
		t.Fatalf("one-shot sessions shed the history: %v", got)
	}
	_, _ = handler(t.Context(), &broker.Call{Principal: broker.Principal{Subject: "bot"}, Binding: broker.BindingMeta{Name: "k8s.pods_list"}})
	if seen["injection"] != true {
		t.Fatalf("session-less call (stdio) has no history: %v", seen)
	}
	if got := oneShot("alice", "k8s.scale"); got["injection"] != false {
		t.Fatalf("history crossed subjects: %v", got)
	}
	// A client that keeps a session gets its own history.
	_, _ = handler(t.Context(), &broker.Call{Principal: broker.Principal{Subject: "bot", SessionID: "bot/s9"}, Binding: broker.BindingMeta{Name: "k8s.pods_list"}})
	if seen["injection"] != false {
		t.Fatalf("lasting session inherited the subject history: %v", seen)
	}
}

func containsValue(calls []any, value string) bool {
	for _, c := range calls {
		for _, v := range c.(map[string]any) {
			if v == value {
				return true
			}
		}
	}
	return false
}

// TestHistoryBoundsSessions: the stalest sessions are dropped first.
func TestHistoryBoundsSessions(t *testing.T) {
	memory := &MemoryHistory{MaxSessions: 3}
	h := &History{Store: memory}
	handler := h.Middleware()(func(context.Context, *broker.Call) (*broker.Result, error) { return &broker.Result{}, nil })
	for i := range 5 {
		_, _ = handler(t.Context(), &broker.Call{Principal: broker.Principal{Subject: "bot", SessionID: fmt.Sprint(i)}})
	}
	if len(memory.sessions) != 3 || memory.sessions[historyKey(broker.Principal{Subject: "bot", SessionID: "4"})] == nil || memory.sessions[historyKey(broker.Principal{Subject: "bot", SessionID: "0"})] != nil {
		t.Fatalf("sessions: %d", len(memory.sessions))
	}
}

// TestHistoryFailsClosed: a history that cannot be read rejects the call
// before any downstream runs.
func TestHistoryFailsClosed(t *testing.T) {
	ran := false
	h := &History{Store: brokenHistory{}}
	_, err := h.Middleware()(func(context.Context, *broker.Call) (*broker.Result, error) {
		ran = true
		return &broker.Result{}, nil
	})(t.Context(), &broker.Call{Principal: broker.Principal{Subject: "bot"}})
	if err == nil || ran {
		t.Fatalf("unreadable history: ran=%v err=%v", ran, err)
	}
}

type brokenHistory struct{}

func (brokenHistory) Load(context.Context, string) (broker.HistorySnapshot, error) {
	return broker.HistorySnapshot{}, errors.New("redis down")
}

func (brokenHistory) Append(context.Context, string, broker.HistoryEntry, int, time.Duration) error {
	return errors.New("redis down")
}
