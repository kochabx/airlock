package connector

import (
	"fmt"
	"testing"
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
