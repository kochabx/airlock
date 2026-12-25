package connector

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestBreakerStates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var transitions []string
		b := broker.NewBreaker(broker.BreakerSettings{FailureThreshold: 3, OpenSeconds: 10, HalfOpenMaxCalls: 1})
		b.OnChange = func(from, to broker.BreakerState) { transitions = append(transitions, string(from)+">"+string(to)) }
		allow := func() (broker.BreakerTicket, error) { return b.Allow() }
		fail := func() { t, _ := allow(); b.Done(t, broker.CallFailed) }
		fail()
		fail()
		if b.State() != broker.CircuitClosed {
			t.Fatal("opened before the threshold")
		}
		ok, _ := allow()
		b.Done(ok, broker.CallHealthy) // a success resets the count
		fail()
		fail()
		fail()
		if _, err := allow(); b.State() != broker.CircuitOpen || !errors.Is(err, broker.ErrCircuitOpen) {
			t.Fatal("did not open after three consecutive failures")
		}
		time.Sleep(9 * time.Second)
		if _, err := allow(); !errors.Is(err, broker.ErrCircuitOpen) {
			t.Fatal("closed before the open period ended")
		}
		time.Sleep(2 * time.Second)
		trial, err := allow()
		if err != nil {
			t.Fatalf("no half-open trial: %v", err)
		}
		if _, err := allow(); !errors.Is(err, broker.ErrCircuitOpen) {
			t.Fatal("more half-open trials than allowed")
		}
		b.Done(trial, broker.CallFailed) // trial failed: open again
		if b.State() != broker.CircuitOpen {
			t.Fatal("failed trial did not reopen the circuit")
		}
		time.Sleep(11 * time.Second)
		// A neutral trial (caller gave up, schema pause) frees the slot and
		// decides nothing.
		trial, _ = allow()
		b.Done(trial, broker.CallNeutral)
		if b.State() != broker.CircuitHalfOpen {
			t.Fatal("a neutral trial decided the circuit")
		}
		trial, _ = allow()
		b.Done(trial, broker.CallHealthy)
		if b.State() != broker.CircuitClosed {
			t.Fatal("successful trial did not close the circuit")
		}
		want := "closed>open open>half_open half_open>open open>half_open half_open>closed"
		if got := joinStrings(transitions); !strings.HasPrefix(got, want) {
			t.Fatalf("transitions %q, want %q", got, want)
		}
		// A call admitted before the circuit opened cannot close it later.
		fail()
		stale, _ := allow()
		fail()
		fail()
		time.Sleep(11 * time.Second)
		probe, _ := allow()
		b.Done(stale, broker.CallHealthy)
		if b.State() != broker.CircuitHalfOpen {
			t.Fatal("a call from an earlier generation decided the half-open trial")
		}
		b.Done(probe, broker.CallHealthy)
		if broker.NewBreaker(broker.BreakerSettings{FailureThreshold: -1}) != nil {
			t.Fatal("negative threshold did not disable the breaker")
		}
	})
}

func joinStrings(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += " "
		}
		out += v
	}
	return out
}

func TestBreakerFastFailsDeadDownstream(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "f", Version: "1"}, nil)
	server.AddTool(&mcp.Tool{Name: "ping", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "pong"}}}, nil
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true})
	var down atomic.Bool
	var hits atomic.Int32
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			hits.Add(1)
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer httpServer.Close()
	source := NewMCP(Upstream{Transport: "http", Endpoint: httpServer.URL, CircuitBreaker: &broker.BreakerSettings{FailureThreshold: 2, OpenSeconds: 1}})
	if err := source.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer source.Stop()
	call := func() error {
		_, err := source.Invoke(t.Context(), &broker.Call{Binding: broker.BindingMeta{Downstream: "ping"}}, broker.SecretLease{})
		return err
	}
	if err := call(); err != nil {
		t.Fatal(err)
	}
	down.Store(true)
	_ = call()
	_ = call()
	before := hits.Load()
	for range 10 {
		if err := call(); broker.Outcome(nil, err) != "circuit_open" {
			t.Fatalf("expected fast failure, got %v", err)
		}
	}
	if hits.Load() != before {
		t.Fatal("an open circuit still sent requests downstream")
	}
	down.Store(false)
	time.Sleep(1100 * time.Millisecond)
	if err := call(); err != nil {
		t.Fatalf("half-open trial did not recover: %v", err)
	}
	if source.Breaker().State() != broker.CircuitClosed {
		t.Fatal("circuit stayed open after recovery")
	}
}
