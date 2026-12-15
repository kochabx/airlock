package connector

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

// P0-18: the local limiter table is bounded.
func TestLocalLimiterBounded(t *testing.T) {
	l := &LocalLimiter{MaxKeys: 10}
	for i := range 10 {
		_, _ = l.Allow(t.Context(), fmt.Sprint(i), 1) // each key spends its only token
	}
	if ok, _ := l.Allow(t.Context(), "new", 1); ok {
		t.Fatal("new key admitted past MaxKeys while all buckets are busy")
	}
	if len(l.buckets) > 10 {
		t.Fatalf("table grew to %d", len(l.buckets))
	}
}

func TestQuotaMiddlewareReadBurstSmoothing(t *testing.T) {
	limiter := &LocalLimiter{}
	terminal := func(context.Context, *broker.Call) (*broker.Result, error) {
		return &broker.Result{}, nil
	}
	p := broker.NewPipeline(terminal, QuotaMiddleware(limiter, Quotas{
		PerTool: func(context.Context, string) int { return 5 },
	}))

	// 8 concurrent read calls against a 5/s limit all complete within readQuotaMaxWait (1s).
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := p.Execute(t.Context(), &broker.Call{
				Principal: broker.Principal{Subject: "reader"},
				Binding:   broker.BindingMeta{Name: "k8s.pods_log", Access: broker.AccessRead},
			})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("expected burst read call to smooth and succeed, got: %v", err)
		}
	}

	// Excess concurrent burst beyond readQuotaMaxWait still fails fast with rate_limited.
	limiter2 := &LocalLimiter{}
	p2 := broker.NewPipeline(terminal, QuotaMiddleware(limiter2, Quotas{
		PerTool: func(context.Context, string) int { return 5 },
	}))
	var wg2 sync.WaitGroup
	errs2 := make(chan error, 15)
	for range 15 {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			_, err := p2.Execute(t.Context(), &broker.Call{
				Principal: broker.Principal{Subject: "reader"},
				Binding:   broker.BindingMeta{Name: "k8s.pods_log", Access: broker.AccessRead},
			})
			errs2 <- err
		}()
	}
	wg2.Wait()
	close(errs2)
	rejected := 0
	for err := range errs2 {
		if broker.Outcome(nil, err) == broker.OutcomeRateLimited {
			rejected++
		}
	}
	if rejected == 0 {
		t.Fatal("expected excess read burst beyond maxWait to be rate limited")
	}

	// Write calls never wait over burst and reject immediately on the 6th call.
	limiter3 := &LocalLimiter{}
	p3 := broker.NewPipeline(terminal, QuotaMiddleware(limiter3, Quotas{
		PerTool: func(context.Context, string) int { return 5 },
	}))
	for i := range 6 {
		_, err := p3.Execute(t.Context(), &broker.Call{
			Principal: broker.Principal{Subject: "writer"},
			Binding:   broker.BindingMeta{Name: "k8s.pods_delete", Access: broker.AccessWrite},
		})
		if i < 5 && err != nil {
			t.Fatalf("write call %d failed unexpectedly: %v", i, err)
		}
		if i == 5 && broker.Outcome(nil, err) != broker.OutcomeRateLimited {
			t.Fatalf("6th write call should reject immediately, got: %v", err)
		}
	}
}
