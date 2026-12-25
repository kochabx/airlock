package policy

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

// History keeps a short, value-free record of each session's recent calls,
// so policy can judge a call by what came before it: a write right after a
// read that returned secrets or planted instructions is a toxic flow even
// when each call alone is fine. It records tool, access, outcome and whether
// egress redacted data or saw injection, never arguments or results.
//
// Policy reads it as input.facts.history:
//
//	{"calls": [{"tool", "access", "outcome", "redacted", "injection", "time"}, ...],
//	 "redacted": bool, "injection": bool}
//
// The flags stay set for the session's lifetime even after the call that set
// them leaves the window. A caller without a lasting session (stdio, or
// stateless HTTP without the session header) is one session per subject, so
// dropping the header cannot shed a tainted history. With a shared Store
// (Redis in postgres mode) every replica sees the same history; a history
// that cannot be read fails the call closed.
type History struct {
	// Store keeps the records (nil: this process, see MemoryHistory).
	Store broker.HistoryStore
	// Size is how many recent calls each session keeps (default 32).
	Size int
	// Idle drops a session after this long without calls (default 1h).
	Idle time.Duration

	once sync.Once
}

func (h *History) size() int { return cmpOr(h.Size, 32) }
func (h *History) idle() time.Duration {
	if h.Idle > 0 {
		return h.Idle
	}
	return time.Hour
}

func cmpOr(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

func (h *History) store() broker.HistoryStore {
	h.once.Do(func() {
		if h.Store == nil {
			h.Store = &MemoryHistory{}
		}
	})
	return h.Store
}

// Middleware attaches the session's history to the call before policy runs
// and records the call's outcome once the inner stages return. Place it
// right before the policy middleware, after canonicalization.
func (h *History) Middleware() broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			key := historyKey(call.Principal)
			snapshot, err := h.store().Load(ctx, key)
			if err != nil {
				return nil, broker.Reject(broker.OutcomeError, "policy history unavailable")
			}
			if call.Facts == nil {
				call.Facts = map[string]any{}
			}
			call.Facts["history"] = facts(snapshot)
			result, err := next(ctx, call)
			// The record must land even when the caller has gone.
			appendCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			appendErr := h.store().Append(appendCtx, key, entry(call, result, err), h.size(), h.idle())
			cancel()
			if appendErr != nil && err == nil {
				return nil, broker.Reject(broker.OutcomeError, "policy history unavailable")
			}
			return result, err
		}
	}
}

// Attach adds the session's history to the call without recording it, for
// read-only authorization paths that must not change what policy sees next.
func (h *History) Attach() broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			snapshot, err := h.store().Load(ctx, historyKey(call.Principal))
			if err != nil {
				return nil, broker.Reject(broker.OutcomeError, "policy history unavailable")
			}
			if call.Facts == nil {
				call.Facts = map[string]any{}
			}
			call.Facts["history"] = facts(snapshot)
			return next(ctx, call)
		}
	}
}

// historyKey is broker.HistoryKey, shared with the LLM proxy.
func historyKey(p broker.Principal) string { return broker.HistoryKey(p) }

// facts is the history as policy input.
func facts(s broker.HistorySnapshot) map[string]any {
	calls := make([]any, 0, len(s.Calls))
	for _, c := range s.Calls {
		calls = append(calls, map[string]any{"tool": c.Tool, "access": c.Access, "outcome": c.Outcome,
			"redacted": c.Redacted, "injection": c.Injection, "time": c.Time.UTC().Format(time.RFC3339Nano)})
	}
	return map[string]any{"calls": calls, "redacted": s.Redacted, "injection": s.Injection}
}

func entry(call *broker.Call, result *broker.Result, err error) broker.HistoryEntry {
	outcome := broker.OutcomeError
	if rejection, ok := errors.AsType[*broker.Rejection](err); ok {
		outcome = rejection.Outcome
	} else if err == nil && result != nil {
		outcome = result.Outcome
	}
	return broker.HistoryEntry{
		Tool: call.Binding.Name, Access: string(call.Binding.Access), Outcome: outcome,
		Redacted:  err == nil && result != nil && result.RedactionsApplied > 0,
		Injection: len(call.Injection) > 0,
		Time:      time.Now(),
	}
}

// MemoryHistory is the single-replica HistoryStore: a fixed ring of entries
// per session and at most MaxSessions sessions, the least recently used
// evicted first.
type MemoryHistory struct {
	// MaxSessions bounds memory (default 10000).
	MaxSessions int

	mu       sync.Mutex
	sessions map[string]*ring
	// order lists sessions from least to most recently used.
	head, tail *ring
}

type ring struct {
	key                 string
	entries             []broker.HistoryEntry
	start, n            int
	redacted, injection bool
	seen                time.Time
	idle                time.Duration
	prev, next          *ring
}

func (m *MemoryHistory) Load(_ context.Context, key string) (broker.HistorySnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := broker.HistorySnapshot{Calls: []broker.HistoryEntry{}}
	r := m.sessions[key]
	// Like the Redis TTL: a session idle past its window reads as empty.
	if r == nil || (r.idle > 0 && time.Since(r.seen) > r.idle) {
		return out, nil
	}
	for i := range r.n {
		out.Calls = append(out.Calls, r.entries[(r.start+i)%len(r.entries)])
	}
	out.Redacted, out.Injection = r.redacted, r.injection
	return out, nil
}

func (m *MemoryHistory) Append(_ context.Context, key string, e broker.HistoryEntry, size int, idle time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessions == nil {
		m.sessions = map[string]*ring{}
	}
	now := e.Time
	m.expire(now, idle)
	r := m.sessions[key]
	if r == nil || len(r.entries) != size {
		r = m.replace(key, r, size)
	} else {
		m.unlink(r)
	}
	m.pushBack(r)
	r.seen, r.idle = now, idle
	r.redacted = r.redacted || e.Redacted
	r.injection = r.injection || e.Injection
	if r.n < len(r.entries) {
		r.entries[(r.start+r.n)%len(r.entries)] = e
		r.n++
	} else {
		r.entries[r.start] = e
		r.start = (r.start + 1) % len(r.entries)
	}
	for len(m.sessions) > cmpOr(m.MaxSessions, 10000) {
		stale := m.head
		m.unlink(stale)
		delete(m.sessions, stale.key)
	}
	return nil
}

// replace starts a session ring of size, keeping old's flags and entries.
func (m *MemoryHistory) replace(key string, old *ring, size int) *ring {
	r := &ring{key: key, entries: make([]broker.HistoryEntry, size)}
	if old != nil {
		m.unlink(old)
		r.redacted, r.injection = old.redacted, old.injection
		for i := range old.n {
			e := old.entries[(old.start+i)%len(old.entries)]
			if r.n < size {
				r.entries[r.n] = e
				r.n++
			} else {
				r.entries[r.start] = e
				r.start = (r.start + 1) % size
			}
		}
	}
	m.sessions[key] = r
	return r
}

// expire drops sessions idle longer than idle, oldest first.
func (m *MemoryHistory) expire(now time.Time, idle time.Duration) {
	for m.head != nil && now.Sub(m.head.seen) > idle {
		stale := m.head
		m.unlink(stale)
		delete(m.sessions, stale.key)
	}
}

func (m *MemoryHistory) unlink(r *ring) {
	if r.prev != nil {
		r.prev.next = r.next
	} else if m.head == r {
		m.head = r.next
	}
	if r.next != nil {
		r.next.prev = r.prev
	} else if m.tail == r {
		m.tail = r.prev
	}
	r.prev, r.next = nil, nil
}

func (m *MemoryHistory) pushBack(r *ring) {
	r.prev, r.next = m.tail, nil
	if m.tail != nil {
		m.tail.next = r
	} else {
		m.head = r
	}
	m.tail = r
}
