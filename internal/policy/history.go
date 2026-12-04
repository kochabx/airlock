package policy

import (
	"context"
	"errors"
	"sync"
	"time"

	"airlock/internal/broker"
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
// dropping the header cannot shed a tainted history. The
// record lives in this replica's memory: an agent whose requests spread over
// replicas is judged on what each replica saw.
type History struct {
	// Size is how many recent calls each session keeps (default 32).
	Size int
	// Idle drops a session after this long without calls (default 1h).
	Idle time.Duration
	// MaxSessions bounds memory; the stalest sessions go first (default 10000).
	MaxSessions int

	mu       sync.Mutex
	sessions map[string]*sessionLog
}

type sessionLog struct {
	calls               []map[string]any
	redacted, injection bool
	seen                time.Time
}

func (h *History) size() int        { return cmpOr(h.Size, 32) }
func (h *History) maxSessions() int { return cmpOr(h.MaxSessions, 10000) }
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

// Middleware attaches the session's history to the call before policy runs
// and records the call's outcome once the inner stages return. Place it
// right before the policy middleware, after canonicalization.
func (h *History) Middleware() broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			key := historyKey(call.Principal)
			if call.Facts == nil {
				call.Facts = map[string]any{}
			}
			call.Facts["history"] = h.snapshot(key, time.Now())
			result, err := next(ctx, call)
			h.record(key, call, result, err)
			return result, err
		}
	}
}

// historyKey scopes history like the loop guard scopes its counters: per
// session when the client keeps one, else per subject.
func historyKey(p broker.Principal) string {
	if p.EphemeralSession || p.SessionID == "" {
		return "subject\x00" + p.Subject
	}
	return "session\x00" + p.Subject + "\x00" + p.SessionID
}

func (h *History) snapshot(key string, now time.Time) map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	calls := []any{}
	s := h.sessions[key]
	if s == nil || now.Sub(s.seen) > h.idle() {
		return map[string]any{"calls": calls, "redacted": false, "injection": false}
	}
	for _, c := range s.calls {
		calls = append(calls, c)
	}
	return map[string]any{"calls": calls, "redacted": s.redacted, "injection": s.injection}
}

func (h *History) record(key string, call *broker.Call, result *broker.Result, err error) {
	outcome := broker.OutcomeError
	if rejection, ok := errors.AsType[*broker.Rejection](err); ok {
		outcome = rejection.Outcome
	} else if err == nil && result != nil {
		outcome = result.Outcome
	}
	redacted := err == nil && result != nil && result.RedactionsApplied > 0
	injection := len(call.Injection) > 0
	now := time.Now()
	entry := map[string]any{"tool": call.Binding.Name, "access": string(call.Binding.Access), "outcome": outcome,
		"redacted": redacted, "injection": injection, "time": now.UTC().Format(time.RFC3339Nano)}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions == nil {
		h.sessions = map[string]*sessionLog{}
	}
	s := h.sessions[key]
	if s == nil || now.Sub(s.seen) > h.idle() {
		s = &sessionLog{seen: now}
		h.sessions[key] = s
		h.evict(now)
	}
	s.seen = now
	s.redacted = s.redacted || redacted
	s.injection = s.injection || injection
	s.calls = append(s.calls, entry)
	if n := len(s.calls) - h.size(); n > 0 {
		s.calls = append(s.calls[:0:0], s.calls[n:]...)
	}
}

// evict runs when a session is added: it drops idle sessions, then the
// stalest ones while the map is over its bound.
func (h *History) evict(now time.Time) {
	if len(h.sessions) <= h.maxSessions() {
		return
	}
	for k, s := range h.sessions {
		if now.Sub(s.seen) > h.idle() {
			delete(h.sessions, k)
		}
	}
	for len(h.sessions) > h.maxSessions() {
		var stalest string
		var oldest time.Time
		for k, s := range h.sessions {
			if stalest == "" || s.seen.Before(oldest) {
				stalest, oldest = k, s.seen
			}
		}
		delete(h.sessions, stalest)
	}
}
