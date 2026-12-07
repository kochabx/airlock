package policy

import (
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

func BenchmarkEvaluate(b *testing.B) {
	compiled, err := Compile(b.Context(), []string{"k8s.list"}, Source{})
	if err != nil {
		b.Fatal(err)
	}
	engine := NewEngine(compiled)
	call := &broker.Call{
		Principal: broker.Principal{Subject: "observer", Agent: "agent", Environment: "staging"},
		Binding:   broker.BindingMeta{Name: "k8s.list", Access: broker.AccessRead, Scope: "namespace"},
		Access:    broker.AccessRead, Args: map[string]any{"namespace": "orders"},
		Facts: map[string]any{"shell": map[string]any{"programs": []any{"journalctl", "grep"}}},
	}
	for b.Loop() {
		if d, err := engine.Evaluate(b.Context(), call); err != nil || d.Kind != broker.DecisionAllow {
			b.Fatal(d, err)
		}
	}
}
