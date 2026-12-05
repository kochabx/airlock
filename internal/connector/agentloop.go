package connector

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"sync"
	"time"

	"airlock/internal/broker"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

// LoopTraces keeps each session's recent failed call signatures. Update
// records an outcome (operation "record") or reports whether signature
// would repeat a failure limit times or alternate with another failure
// (operation "check").
type LoopTraces interface {
	Update(ctx context.Context, key, signature, operation, outcome string, limit int) (bool, error)
}

// AgentLoop tracks consecutive failed completions and alternating failures.
type AgentLoop struct {
	// Traces holds the history (nil: in memory).
	Traces LoopTraces
	Limit  int
	once   sync.Once
}

var loopBlocks, _ = otel.Meter("airlock/connector").Int64Counter("airlock.loop.blocked")

func (g *AgentLoop) update(ctx context.Context, key, signature, operation, outcome string) (bool, error) {
	g.once.Do(func() {
		if g.Traces == nil {
			g.Traces = &MemoryLoopTraces{}
		}
	})
	limit := g.Limit
	if limit <= 0 {
		limit = 2
	}
	return g.Traces.Update(ctx, key, signature, operation, outcome, limit)
}

type loopTrace struct {
	Calls   []string  `json:"calls"`
	Expires time.Time `json:"expires"`
}

// MemoryLoopTraces keeps loop history in this process.
type MemoryLoopTraces struct {
	mu     sync.Mutex
	traces map[string]loopTrace
}

func (g *MemoryLoopTraces) Update(_ context.Context, key, signature, operation, outcome string, limit int) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.traces == nil {
		g.traces = map[string]loopTrace{}
	}
	now := time.Now()
	trace := g.traces[key]
	if now.After(trace.Expires) {
		delete(g.traces, key)
		trace = loopTrace{}
	}
	if len(g.traces) >= 10000 {
		for key, item := range g.traces {
			if now.After(item.Expires) {
				delete(g.traces, key)
			}
		}
	}
	if operation == "record" {
		if outcome == "success" {
			trace.Calls = nil
		} else {
			trace.Calls = append(trace.Calls, signature)
		}
		if len(trace.Calls) > 32 {
			trace.Calls = trace.Calls[len(trace.Calls)-32:]
		}
		if len(g.traces) >= 10000 && trace.Expires.IsZero() {
			return false, fmt.Errorf("loop trace capacity reached")
		}
		trace.Expires = now.Add(15 * time.Minute)
		g.traces[key] = trace
		return false, nil
	}
	count := 0
	for i := len(trace.Calls) - 1; i >= 0 && trace.Calls[i] == signature; i-- {
		count++
	}
	n := len(trace.Calls)
	alternating := n >= 4 && trace.Calls[n-1] == trace.Calls[n-3] && trace.Calls[n-2] == trace.Calls[n-4] &&
		trace.Calls[n-1] != trace.Calls[n-2] &&
		signature == trace.Calls[n-2]
	return count >= limit || alternating, nil
}

func (g *AgentLoop) Middleware() broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			p := call.Principal
			session := p.SessionID
			if p.EphemeralSession || session == "" {
				session = p.Subject + "/" + p.Agent
			}
			key := fmt.Sprintf("airlock:agentloop:%x", sha256.Sum256([]byte(p.Tenant+"\x00"+p.Subject+"\x00"+session)))
			args := call.Args
			raw := []byte(nil)
			if args == nil {
				if err := json.Unmarshal(call.RawArgs, &args); err != nil {
					raw = call.RawArgs
				}
			}
			if raw == nil {
				raw, _ = json.Marshal(args, json.Deterministic(true))
			}
			signature := fmt.Sprintf("%s:%x", call.Name, sha256.Sum256(raw))
			blocked, err := g.update(ctx, key, signature, "check", "")
			if err != nil {
				return nil, broker.Deny(broker.OutcomeLoopBlocked, "loop_guard_unavailable", "loop history unavailable")
			}
			if blocked {
				loopBlocks.Add(ctx, 1, metric.WithAttributes())
				return nil, broker.Deny(
					broker.OutcomeLoopBlocked,
					"repeated_failure",
					"repeated or alternating calls failed; change the arguments or choose another tool",
				)
			}
			result, err := next(ctx, call)
			if ctx.Err() != nil || broker.Outcome(result, err) == broker.OutcomeRateLimited {
				return result, err
			}
			outcome := "failure"
			if err == nil {
				outcome = "success"
			}
			recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer cancel()
			_, _ = g.update(recordCtx, key, signature, "record", outcome)
			return result, err
		}
	}
}
