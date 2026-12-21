package connector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

// LoopLimits stop an agent stuck in a loop. Zero disables a limit.
type LoopLimits struct {
	// MaxCallsPerSession caps calls in one MCP session (the count ends
	// SessionIdle after its last call). Stateless HTTP requests without a
	// session header have no session and no budget.
	MaxCallsPerSession int
	// RepeatFailureLimit rejects a call once the same tool with the same
	// arguments has failed this many times in a row in the session.
	RepeatFailureLimit int
	SessionIdle        time.Duration
	FailureWindow      time.Duration
}

// Loop guard outcome and reasons (audit) — the agent sees the codes in
// Explain.
const (
	loopOutcome       = broker.OutcomeLoopBlocked
	reasonBudget      = "session_call_budget_exceeded"
	reasonRepeatedErr = "repeated_failure"
)

// LoopGuard counts calls per session and consecutive identical failures.
// It can run before or after exports.Middleware (falling back to call.Name
// and call.RawArgs when Binding or Args have not been resolved yet). A counter
// error fails closed, like the quota limiter.
func LoopGuard(counter broker.Counter, limits LoopLimits) broker.Middleware {
	if limits.SessionIdle <= 0 {
		limits.SessionIdle = time.Hour
	}
	if limits.FailureWindow <= 0 {
		limits.FailureWindow = 15 * time.Minute
	}
	unavailable := func(err error) error {
		return &broker.Rejection{
			Outcome: loopOutcome,
			Reason:  "loop_guard_unavailable",
			Message: "loop guard unavailable",
			Err:     err,
		}
	}
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			p := call.Principal
			// stdio has no session ID: the process serves one client, so the
			// caller is the session. A one-request HTTP session cannot hold a
			// budget; its repeated failures are tracked per caller.
			scope := "session:" + p.SessionID
			if p.EphemeralSession || p.SessionID == "" {
				scope = "subject:" + p.Subject
			}
			if limits.MaxCallsPerSession > 0 && !p.EphemeralSession {
				n, err := counter.Incr(ctx, "loop:calls:"+scope, limits.SessionIdle)
				if err != nil {
					return nil, unavailable(err)
				}
				if n > int64(limits.MaxCallsPerSession) {
					return nil, broker.Deny(loopOutcome, reasonBudget, "session call budget exhausted")
				}
			}
			if limits.RepeatFailureLimit <= 0 {
				return next(ctx, call)
			}
			tool := call.Binding.Name
			if tool == "" {
				tool = call.Name
			}
			key := "loop:fail:" + scope + ":" + tool + ":" + callArgsDigest(call)
			failures, err := counter.Get(ctx, key)
			if err != nil {
				return nil, unavailable(err)
			}
			if failures >= int64(limits.RepeatFailureLimit) {
				return nil, broker.Deny(loopOutcome, reasonRepeatedErr, "the same call failed repeatedly")
			}
			result, err := next(ctx, call)
			switch outcome := broker.Outcome(result, err); {
			case err == nil:
				if failures > 0 {
					_ = counter.Reset(ctx, key)
				}
			case outcome != broker.OutcomeRateLimited && outcome != loopOutcome:
				_, _ = counter.Incr(ctx, key, limits.FailureWindow)
			}
			return result, err
		}
	}
}

func callArgsDigest(call *broker.Call) string {
	sum, err := digestArguments(call)
	if err != nil {
		return "unhashable"
	}
	return hex.EncodeToString(sum[:12])
}

// digestArguments shares stable argument encoding across loop counters.
func digestArguments(call *broker.Call) ([sha256.Size]byte, error) {
	args := call.Args
	if args == nil {
		trimmed := bytes.TrimSpace(call.RawArgs)
		if len(trimmed) != 0 && json.Unmarshal(trimmed, &args) != nil {
			return sha256.Sum256(call.RawArgs), nil //nolint:nilerr // Preserve an identity for malformed arguments.
		}
	}
	raw, err := json.Marshal(args, json.Deterministic(true))
	return sha256.Sum256(raw), err
}

// MemoryCounter is a Counter for one replica.
type MemoryCounter struct {
	mu      sync.Mutex
	entries map[string]counterEntry
}

type counterEntry struct {
	n       int64
	expires time.Time
}

func (m *MemoryCounter) Incr(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	return m.IncrBy(ctx, key, 1, ttl)
}

func (m *MemoryCounter) IncrBy(_ context.Context, key string, delta int64, ttl time.Duration) (int64, error) {
	return m.incr(key, delta, ttl, false)
}

func (m *MemoryCounter) IncrWindow(_ context.Context, key string, ttl time.Duration) (int64, error) {
	return m.incr(key, 1, ttl, true)
}

func (m *MemoryCounter) incr(key string, delta int64, ttl time.Duration, fixed bool) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if m.entries == nil {
		m.entries = map[string]counterEntry{}
	}
	if len(m.entries) > 10_000 {
		for k, e := range m.entries {
			if now.After(e.expires) {
				delete(m.entries, k)
			}
		}
		if len(m.entries) >= 20_000 {
			if _, exists := m.entries[key]; !exists {
				return 0, errors.New("memory counter capacity reached")
			}
		}
	}
	e := m.entries[key]
	if !now.Before(e.expires) {
		e = counterEntry{expires: now.Add(ttl)}
	}
	if !fixed {
		e.expires = now.Add(ttl)
	}
	e.n += delta
	m.entries[key] = e
	return e.n, nil
}

func (m *MemoryCounter) Get(_ context.Context, key string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.entries[key]; ok && time.Now().Before(e.expires) {
		return e.n, nil
	}
	return 0, nil
}

func (m *MemoryCounter) Reset(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, key)
	return nil
}
