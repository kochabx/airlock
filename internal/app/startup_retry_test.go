package app

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"testing"
)

func TestStartupRetryRecoversAfterConnectionRefused(t *testing.T) {
	attempts := 0
	err := retryStartup(t.Context(), transientStartupNetwork, func(context.Context) error {
		attempts++
		if attempts == 1 {
			return fmt.Errorf("open dependency: %w", syscall.ECONNREFUSED)
		}
		return nil
	})
	if err != nil || attempts != 2 {
		t.Fatalf("attempts = %d, error = %v", attempts, err)
	}
}

func TestStartupRetryStopsOnPermanentErrors(t *testing.T) {
	for _, message := range []string{"password authentication failed", "certificate is not trusted", "migration failed", "sending initialize: Unauthorized"} {
		t.Run(message, func(t *testing.T) {
			want := errors.New(message)
			attempts := 0
			err := retryStartup(t.Context(), transientRunnerStartup, func(context.Context) error {
				attempts++
				return want
			})
			if !errors.Is(err, want) || attempts != 1 {
				t.Fatalf("attempts = %d, error = %v", attempts, err)
			}
		})
	}
}

func TestStartupRetryRecognizesMCPGatewayResponse(t *testing.T) {
	for _, status := range []string{"Bad Gateway", "Service Unavailable", "Gateway Timeout"} {
		err := fmt.Errorf("calling initialize: rejected by transport: sending initialize: %s", status)
		if !transientRunnerStartup(err) {
			t.Errorf("%s was classified as permanent", status)
		}
	}
}
