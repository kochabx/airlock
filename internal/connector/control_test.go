package connector

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"airlock/internal/broker"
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
