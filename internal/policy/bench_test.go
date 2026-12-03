package policy

import (
	"testing"

	"airlock/internal/broker"
)

func BenchmarkEvaluate(b *testing.B) {
	compiled, err := Compile(b.Context(), []string{"k8s.list"}, []string{"orders"}, Source{})
	if err != nil {
		b.Fatal(err)
	}
	engine := NewEngine(compiled)
	call := &broker.Call{
		Principal: broker.Principal{Subject: "observer", Agent: "agent", Environment: "staging"},
		Binding:   broker.BindingMeta{Name: "k8s.list", Risk: broker.RiskRead, Scope: "namespace"},
		Risk:      broker.RiskRead, Args: map[string]any{"namespace": "orders"},
		Facts: map[string]any{"shell": map[string]any{"programs": []any{"journalctl", "grep"}}},
	}
	for b.Loop() {
		if d, err := engine.Evaluate(b.Context(), call); err != nil || d.Kind != broker.DecisionAllow {
			b.Fatal(d, err)
		}
	}
}
