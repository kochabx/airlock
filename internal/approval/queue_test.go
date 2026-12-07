package approval

import (
	"sync"
	"testing"
	"time"
)

func TestQueueKeepsOrderPerKeyAndBoundsPending(t *testing.T) {
	q := NewQueue(4, 64)
	var mu sync.Mutex
	got := map[string][]int{}
	for i := range 20 {
		for _, key := range []string{"a", "b"} {
			if !q.Submit(key, func() {
				time.Sleep(time.Millisecond)
				mu.Lock()
				got[key] = append(got[key], i)
				mu.Unlock()
			}) {
				t.Fatal("job refused below the limit")
			}
		}
	}
	if err := q.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"a", "b"} {
		if len(got[key]) != 20 {
			t.Fatalf("%s ran %d jobs", key, len(got[key]))
		}
		for i, v := range got[key] {
			if v != i {
				t.Fatalf("%s out of order: %v", key, got[key])
			}
		}
	}
	if q.Submit("a", func() {}) {
		t.Fatal("closed queue accepted a job")
	}

	block := make(chan struct{})
	small := NewQueue(1, 2)
	small.Submit("x", func() { <-block })
	small.Submit("x", func() {})
	if small.Submit("y", func() {}) {
		t.Fatal("full queue accepted a job")
	}
	close(block)
	_ = small.Close(t.Context())
}
