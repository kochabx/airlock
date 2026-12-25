package connector

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/kochabx/airlock/internal/broker"
)

func TestRetryAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		control := NewControl(1, 2, 1, 10)
		tries := 0
		result, err := control.Run(t.Context(), func(context.Context) (*broker.Result, error) {
			tries++
			if tries == 1 {
				return nil, errors.New("transient failure")
			}
			return &broker.Result{}, nil
		})
		if err != nil || result == nil || tries != 2 {
			t.Fatalf("got %v, %v, %d tries", result, err, tries)
		}
		_, err = control.Run(t.Context(), func(ctx context.Context) (*broker.Result, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestNoRetryForDeterministicFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		control := NewControl(5, 3, 1, 0)
		for _, err := range []error{
			broker.Deny(broker.OutcomeRejected, "denied", "no"),
			&broker.Rejection{Outcome: broker.OutcomeDownstreamError, Message: "downstream tool failed", Detail: "bad argument"},
			&broker.Rejection{Outcome: broker.OutcomeSchemaPaused, Message: "paused"},
		} {
			tries := 0
			_, got := control.Run(t.Context(), func(context.Context) (*broker.Result, error) { tries++; return nil, err })
			if tries != 1 || !errors.Is(got, err) {
				t.Fatalf("%v retried %d times", err, tries)
			}
		}
		tries := 0
		transport := &broker.Rejection{Outcome: broker.OutcomeDownstreamError, Err: errors.New("connection reset")}
		_, _ = control.Run(t.Context(), func(context.Context) (*broker.Result, error) { tries++; return nil, transport })
		if tries != 4 {
			t.Fatalf("transport failure tried %d times, want 4", tries)
		}
	})
}

func TestBackoffFreesTheSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		control := NewControl(30, 1, 1, 0)
		failing := make(chan struct{})
		go func() {
			first := true
			_, _ = control.Run(t.Context(), func(context.Context) (*broker.Result, error) {
				if first {
					first = false
					close(failing)
					return nil, errors.New("transient")
				}
				return &broker.Result{}, nil
			})
		}()
		<-failing
		synctest.Wait() // the first call now sleeps in its backoff
		done := make(chan struct{})
		go func() {
			_, _ = control.Run(t.Context(), func(context.Context) (*broker.Result, error) { return &broker.Result{}, nil })
			close(done)
		}()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("a call waiting out its backoff kept the only slot")
		}
	})
}
