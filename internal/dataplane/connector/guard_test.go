package connector

import (
	"context"
	"errors"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

// Resource reads and prompts go through the breaker: a failing downstream
// opens it, and a later read is refused without dialing.
func TestResourceAndPromptUseBreaker(t *testing.T) {
	s := NewMCP(Upstream{CircuitBreaker: &broker.BreakerSettings{FailureThreshold: 1}})
	b := s.Breaker()
	ticket, err := b.Allow()
	if err != nil {
		t.Fatal(err)
	}
	b.Done(ticket, broker.CallFailed)

	for _, kind := range []string{broker.KindResource, broker.KindPrompt} {
		_, err := s.forward(context.Background(), &broker.Call{Kind: kind, Args: map[string]any{"uri": "x://y"}})
		var rej *broker.Rejection
		if !errors.As(err, &rej) || rej.Outcome != broker.OutcomeCircuitOpen {
			t.Fatalf("%s: err = %v, want circuit open", kind, err)
		}
	}
}

func TestPauseRejection(t *testing.T) {
	if r := pauseRejection(ErrSchemaDrift, "resource"); r == nil || r.Outcome != broker.OutcomeSchemaPaused {
		t.Fatalf("drift = %+v", r)
	}
	if r := pauseRejection(errors.New("x"), "resource"); r != nil {
		t.Fatalf("other = %+v", r)
	}
}
