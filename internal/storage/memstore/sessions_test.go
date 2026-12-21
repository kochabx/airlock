package memstore

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

func TestMemoryConcurrentSaves(t *testing.T) {
	m := &Sessions{}
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() { _ = m.SaveArtifact(context.Background(), fmt.Sprint(i), "o", []byte("x")) })
	}
	wg.Wait()
	if len(m.artifacts) != broker.MaxOwnerArtifacts {
		t.Fatalf("owner bound not kept under concurrency: %d", len(m.artifacts))
	}
}
