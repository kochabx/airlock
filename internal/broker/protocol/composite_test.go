package protocol

import (
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

func TestCompositeValidation(t *testing.T) {
	plan := Composite{Name: "gateway.composite.diagnostic", InputSchema: map[string]any{"type": "object"}, Steps: []CompositeStep{
		{ID: "a", Tool: "read"}, {ID: "b", Tool: "read", DependsOn: []string{"a"}, Arguments: map[string]any{"value": map[string]any{"$ref": "/steps/a/data"}}},
	}}
	tools := map[string]broker.AccessLevel{"read": broker.AccessRead, "write": broker.AccessWrite}
	if err := ValidateComposites([]Composite{plan}, tools); err != nil {
		t.Fatal(err)
	}
	plan.Steps[0].DependsOn = []string{"b"}
	if ValidateComposites([]Composite{plan}, tools) == nil {
		t.Fatal("cycle accepted")
	}
	plan.Steps[0].DependsOn = nil
	plan.Steps[1].DependsOn = nil
	if ValidateComposites([]Composite{plan}, tools) == nil {
		t.Fatal("undeclared dependency reference accepted")
	}
	plan.Steps[1].DependsOn = []string{"a"}
	plan.Steps[0].Tool = "write"
	if ValidateComposites([]Composite{plan}, tools) == nil {
		t.Fatal("write step accepted")
	}
}
