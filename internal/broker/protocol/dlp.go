package protocol

import (
	"context"
	"github.com/kochabx/airlock/internal/broker"
	"maps"
	"sync"
)

type dlpContextKey struct{}

type dlpCounts struct {
	mu             sync.Mutex
	rules          map[string]int
	withholdReason string
}

// WithDLPFindings attaches the safe rule counts for one governed request.
func WithDLPFindings(ctx context.Context) context.Context {
	return context.WithValue(ctx, dlpContextKey{}, &dlpCounts{})
}

func RecordDLPFindings(ctx context.Context, counts map[string]int) {
	if len(counts) == 0 || ctx == nil {
		return
	}
	state, _ := ctx.Value(dlpContextKey{}).(*dlpCounts)
	if state == nil {
		return
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.rules == nil {
		state.rules = make(map[string]int)
	}
	for id, count := range counts {
		state.rules[id] += count
	}
}

func DLPFindings(ctx context.Context) map[string]int {
	state, _ := ctx.Value(dlpContextKey{}).(*dlpCounts)
	if state == nil {
		return nil
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	return maps.Clone(state.rules)
}

// ValueScrubber inspects a decoded value while preserving structural context.
type ValueScrubber interface {
	ScrubValue(value any) (valueOut any, redactions int, injection []string, blocked bool)
}

const (
	DLPPolicyWithheld = "dlp_withheld"
	DLPStreamLimit    = "dlp_stream_limit"
	DLPStreamBoundary = "dlp_stream_boundary"
)

func RecordDLPWithhold(ctx context.Context, reason string) {
	if ctx == nil {
		return
	}
	state, _ := ctx.Value(dlpContextKey{}).(*dlpCounts)
	if state == nil {
		return
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.withholdReason == "" {
		state.withholdReason = reason
	}
}

// EgressWithhold classifies a request that the scrubber blocked.
func EgressWithhold(ctx context.Context) (outcome, reason string) {
	if state, _ := ctx.Value(dlpContextKey{}).(*dlpCounts); state != nil {
		state.mu.Lock()
		defer state.mu.Unlock()
		if state.withholdReason != "" {
			return broker.OutcomeDLPWithheld, state.withholdReason
		}
	}
	return broker.OutcomeInjectionWithheld, "prompt_injection"
}
