package connector

import (
	"context"
	"sync"
)

// DriftMark records that a replica saw a downstream tool descriptor that no
// longer matches its pin. Expected is the pin the mark was raised against:
// once the lock moves on, a mark for an older pin is stale.
type DriftMark struct {
	Upstream string `json:"upstream"`
	Tool     string `json:"tool"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
}

// DriftStore shares drift between gateway replicas so one replica's
// detection pauses the server everywhere.
type DriftStore interface {
	// Report records a mark and notifies every watcher.
	Report(ctx context.Context, mark DriftMark) error
	// Marks lists the marks for one server.
	Marks(ctx context.Context, server string) ([]DriftMark, error)
	// Clear removes the marks for one server.
	Clear(ctx context.Context, server string) error
	// Watch calls f for every mark reported (by any replica) until ctx ends.
	Watch(ctx context.Context, f func(DriftMark)) error
}

// MemoryDrift is the single-replica DriftStore.
type MemoryDrift struct {
	mu       sync.Mutex
	marks    map[string]map[string]DriftMark
	watchers map[int]func(DriftMark)
	next     int
}

func (m *MemoryDrift) Report(_ context.Context, mark DriftMark) error {
	m.mu.Lock()
	if m.marks == nil {
		m.marks = map[string]map[string]DriftMark{}
	}
	if m.marks[mark.Upstream] == nil {
		m.marks[mark.Upstream] = map[string]DriftMark{}
	}
	m.marks[mark.Upstream][mark.Tool] = mark
	watchers := make([]func(DriftMark), 0, len(m.watchers))
	for _, w := range m.watchers {
		watchers = append(watchers, w)
	}
	m.mu.Unlock()
	for _, w := range watchers {
		w(mark)
	}
	return nil
}

func (m *MemoryDrift) Marks(_ context.Context, server string) ([]DriftMark, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []DriftMark
	for _, mark := range m.marks[server] {
		out = append(out, mark)
	}
	return out, nil
}

func (m *MemoryDrift) Clear(_ context.Context, server string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.marks, server)
	return nil
}

func (m *MemoryDrift) Watch(ctx context.Context, f func(DriftMark)) error {
	m.mu.Lock()
	if m.watchers == nil {
		m.watchers = map[int]func(DriftMark){}
	}
	id := m.next
	m.next++
	m.watchers[id] = f
	m.mu.Unlock()
	<-ctx.Done()
	m.mu.Lock()
	delete(m.watchers, id)
	m.mu.Unlock()
	return nil
}
