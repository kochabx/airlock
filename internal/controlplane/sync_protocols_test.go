package controlplane

import (
	"slices"
	"testing"
)

func TestReloadProtocolSections(t *testing.T) {
	cur := Config{LLM: &LLM{Routes: map[string]LLMRoute{"a": {}}}}
	next := Config{LLM: &LLM{Routes: map[string]LLMRoute{"b": {}}}}
	next.Limits.LoopGuard = true
	if got := RestartRequired(cur, next); len(got) != 0 {
		t.Fatalf("route and loopGuard change need restart: %v", got)
	}
	next.LLM = nil
	if got := RestartRequired(cur, next); !slices.Contains(got, "llm") {
		t.Fatalf("disabling llm = %v", got)
	}
	if got := RestartRequired(Config{}, Config{A2A: &A2A{}}); !slices.Contains(got, "a2a") {
		t.Fatalf("enabling a2a = %v", got)
	}
}
