package connector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"sync"
	"time"

	"airlock/internal/broker"
	"github.com/redis/go-redis/v9"
)

// Counter keeps sliding counters: each Incr extends the key's lifetime.
// Implementations may be process-local or shared by every replica.
type Counter interface {
	Incr(ctx context.Context, key string, ttl time.Duration) (int64, error)
	Get(ctx context.Context, key string) (int64, error)
	Reset(ctx context.Context, key string) error
}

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
// broker.Explain.
const (
	loopOutcome       = broker.OutcomeLoopBlocked
	reasonBudget      = "session_call_budget_exceeded"
	reasonRepeatedErr = "repeated_failure"
)

// LoopGuard counts calls per session and consecutive identical failures.
// It runs after the binding and arguments are resolved. A counter error
// fails closed, like the quota limiter.
func LoopGuard(counter Counter, limits LoopLimits) broker.Middleware {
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
			key := "loop:fail:" + scope + ":" + call.Binding.Name + ":" + argsDigest(call.Args)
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
			case outcome != "rate_limited" && outcome != loopOutcome:
				_, _ = counter.Incr(ctx, key, limits.FailureWindow)
			}
			return result, err
		}
	}
}

// argsDigest identifies arguments independent of key order.
func argsDigest(args map[string]any) string {
	raw, err := json.Marshal(args, json.Deterministic(true))
	if err != nil {
		return "unhashable"
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:12])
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

func (m *MemoryCounter) Incr(_ context.Context, key string, ttl time.Duration) (int64, error) {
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
	}
	e := m.entries[key]
	if now.After(e.expires) {
		e.n = 0
	}
	e.n++
	e.expires = now.Add(ttl)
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

// RedisCounter shares counters between replicas.
type RedisCounter struct {
	Client *redis.Client
	Prefix string
}

var slidingIncr = redis.NewScript(`
local n = redis.call("INCR", KEYS[1])
redis.call("PEXPIRE", KEYS[1], ARGV[1])
return n`)

func (r RedisCounter) Incr(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	return slidingIncr.Run(ctx, r.Client, []string{r.Prefix + key}, ttl.Milliseconds()).Int64()
}

func (r RedisCounter) Get(ctx context.Context, key string) (int64, error) {
	n, err := r.Client.Get(ctx, r.Prefix+key).Int64()
	if err == redis.Nil {
		return 0, nil
	}
	return n, err
}

func (r RedisCounter) Reset(ctx context.Context, key string) error {
	return r.Client.Del(ctx, r.Prefix+key).Err()
}
