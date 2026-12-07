package ingress

import (
	"context"
	"slices"
	"sync"

	"github.com/kochabx/airlock/internal/broker"
)

// isMetaTool reports the gateway's own tools that never reach the pipeline.
func (s *Server) isMetaTool(name string) bool {
	switch name {
	case SearchToolsTool:
		return s.Search != nil
	case QueryArtifactTool:
		return s.artifactsEnabled()
	case RequestAccessTool, AccessOptionsTool:
		return s.Access != nil
	}
	return false
}

// compositeTrace collects what each composite step's pipeline decided, so
// the composite's output is held to the strictest of them.
type compositeTrace struct {
	mu          sync.Mutex
	obligations broker.Obligations
	injection   []string
	redactions  int
}

type compositeTraceKey struct{}

func withCompositeTrace(ctx context.Context, t *compositeTrace) context.Context {
	return context.WithValue(ctx, compositeTraceKey{}, t)
}

func compositeTraceFrom(ctx context.Context) *compositeTrace {
	t, _ := ctx.Value(compositeTraceKey{}).(*compositeTrace)
	return t
}

func (t *compositeTrace) record(call *broker.Call, result *broker.Result) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.obligations = tighten(t.obligations, call.Decision.Obligations)
	for _, signal := range call.Injection {
		if !slices.Contains(t.injection, signal) {
			t.injection = append(t.injection, signal)
		}
	}
	if result != nil {
		t.redactions += result.RedactionsApplied
	}
}

// redactRank orders redaction profiles from loosest to strictest; an
// unknown profile ranks strictest so egress refuses it.
var redactRank = map[string]int{"": 0, broker.RedactStandard: 1, broker.RedactStrict: 2, broker.RedactMaximum: 3}

func rank(profile string) int {
	if r, ok := redactRank[profile]; ok {
		return r
	}
	return len(redactRank)
}

// tighten merges two sets of output obligations, keeping the stricter of
// each: the higher redaction profile, any pseudonymization or injection
// blocking, and the smaller nonzero output bound.
func tighten(a, b broker.Obligations) broker.Obligations {
	if rank(b.RedactProfile) > rank(a.RedactProfile) {
		a.RedactProfile = b.RedactProfile
	}
	a.Pseudonymize = a.Pseudonymize || b.Pseudonymize
	a.BlockPromptInjection = a.BlockPromptInjection || b.BlockPromptInjection
	a.MaxOutputBytes = minPositive(a.MaxOutputBytes, b.MaxOutputBytes)
	a.MaxOutputLines = minPositive(a.MaxOutputLines, b.MaxOutputLines)
	return a
}

func minPositive(a, b int) int {
	switch {
	case a <= 0:
		return b
	case b <= 0:
		return a
	}
	return min(a, b)
}
