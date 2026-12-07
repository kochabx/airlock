package controlplane

import (
	"slices"
	"testing"
)

func TestReloadProtocolSections(t *testing.T) {
	cur := Config{LLM: &LLM{Enabled: true, Routes: map[string]LLMRoute{"a": {}}}}
	next := Config{LLM: &LLM{Enabled: true, Routes: map[string]LLMRoute{"b": {}}}}
	next.Agent.Calls.LoopGuard = true
	if got := RestartRequired(cur, next); len(got) != 0 {
		t.Fatalf("route and loopGuard change need restart: %v", got)
	}
	next.LLM.Enabled = false
	if got := RestartRequired(cur, next); !slices.Contains(got, "llm.enabled") {
		t.Fatalf("disabling llm = %v", got)
	}
	if got := RestartRequired(Config{}, Config{A2A: &A2A{Enabled: true}}); !slices.Contains(got, "a2a.enabled") {
		t.Fatalf("enabling a2a = %v", got)
	}
}
