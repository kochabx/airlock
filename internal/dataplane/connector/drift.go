package connector

import (
	"context"
	"github.com/kochabx/airlock/internal/broker"
	"sync"
)

// MemoryDrift is the single-replica DriftStore.
type MemoryDrift struct {
	mu       sync.Mutex
	marks    map[string]map[string]broker.DriftMark
	watchers map[int]func(broker.DriftMark)
	next     int
}

func (m *MemoryDrift) Report(_ context.Context, mark broker.DriftMark) error {
	m.mu.Lock()
	if m.marks == nil {
		m.marks = map[string]map[string]broker.DriftMark{}
	}
	if m.marks[mark.Upstream] == nil {
		m.marks[mark.Upstream] = map[string]broker.DriftMark{}
	}
	m.marks[mark.Upstream][mark.Tool] = mark
	watchers := make([]func(broker.DriftMark), 0, len(m.watchers))
	for _, w := range m.watchers {
		watchers = append(watchers, w)
	}
	m.mu.Unlock()
	for _, w := range watchers {
		w(mark)
	}
	return nil
}

func (m *MemoryDrift) Marks(_ context.Context, server string) ([]broker.DriftMark, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []broker.DriftMark
	for _, mark := range m.marks[server] {
		out = append(out, mark)
	}
	return out, nil
}

func (m *MemoryDrift) Clear(_ context.Context, server string) error {
	m.mu.Lock()
	delete(m.marks, server)
	watchers := make([]func(broker.DriftMark), 0, len(m.watchers))
	for _, w := range m.watchers {
		watchers = append(watchers, w)
	}
	m.mu.Unlock()
	for _, w := range watchers {
		w(broker.DriftMark{Upstream: server})
	}
	return nil
}

func (m *MemoryDrift) Watch(ctx context.Context, f func(broker.DriftMark)) error {
	m.mu.Lock()
	if m.watchers == nil {
		m.watchers = map[int]func(broker.DriftMark){}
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
