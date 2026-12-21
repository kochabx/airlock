package httpserver

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestIdPCacheSharesRefreshAfterCallerCancellation(t *testing.T) {
	var cache IdPCache[string]
	var calls atomic.Int32
	started := make(chan struct{})
	unblock := make(chan struct{})
	fetch := func(ctx context.Context) (string, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		select {
		case <-unblock:
			return "document", nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	usable := func(value string) bool { return value != "" }
	first, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		_, err := cache.Get(first, t.Context(), time.Hour, 0, usable, fetch)
		finished <- err
	}()
	<-started
	cancel()
	if err := <-finished; !errors.Is(err, context.Canceled) {
		t.Fatalf("first waiter ended with %v", err)
	}
	close(unblock)
	value, err := cache.Get(t.Context(), t.Context(), time.Hour, 0, usable, fetch)
	if err != nil || value != "document" || calls.Load() != 1 {
		t.Fatalf("shared refresh = %q, %v (%d fetches)", value, err, calls.Load())
	}
}
