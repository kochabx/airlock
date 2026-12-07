package approval

import (
	"context"
	"sync"
)

// Queue runs notification jobs on a fixed pool of workers. Jobs that share
// a key run one at a time in submission order (a Lark card is created
// before it is updated); jobs of different keys run in parallel. A full
// queue drops new jobs instead of growing without bound.
type Queue struct {
	mu        sync.Mutex
	jobs      map[string][]func()
	scheduled map[string]bool
	ready     chan string
	pending   int
	limit     int
	closed    bool
	workers   sync.WaitGroup
}

// NewQueue starts workers that drain at most limit pending jobs.
func NewQueue(workers, limit int) *Queue {
	workers, limit = max(workers, 1), max(limit, 1)
	q := &Queue{jobs: map[string][]func(){}, scheduled: map[string]bool{}, ready: make(chan string, limit), limit: limit}
	for range workers {
		q.workers.Go(q.work)
	}
	return q
}

// Submit queues job under key and reports whether it was accepted.
func (q *Queue) Submit(key string, job func()) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.pending >= q.limit {
		return false
	}
	q.pending++
	q.jobs[key] = append(q.jobs[key], job)
	if !q.scheduled[key] {
		q.scheduled[key] = true
		q.ready <- key // never blocks: at most limit keys are scheduled
	}
	return true
}

func (q *Queue) work() {
	for key := range q.ready {
		for {
			q.mu.Lock()
			list := q.jobs[key]
			if len(list) == 0 {
				delete(q.jobs, key)
				delete(q.scheduled, key)
				q.mu.Unlock()
				break
			}
			job := list[0]
			q.jobs[key] = list[1:]
			q.mu.Unlock()
			job()
			q.mu.Lock()
			q.pending--
			q.mu.Unlock()
		}
	}
}

// Close stops accepting jobs and waits until queued ones ran or ctx ends.
func (q *Queue) Close(ctx context.Context) error {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.ready)
	}
	q.mu.Unlock()
	done := make(chan struct{})
	go func() {
		q.workers.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// defaultQueue serves Notifying values built without a Queue.
var defaultQueue = sync.OnceValue(func() *Queue { return NewQueue(8, 1024) })
