package policy

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

type fixedDecision broker.Decision

func (f fixedDecision) Evaluate(context.Context, *broker.Call) (broker.Decision, error) {
	return broker.Decision(f), nil
}

// TestForcedArgsNumbersAndNilArgs: a forced number matches the executed
// plan's argument whatever its Go type, and nil arguments do not panic.
func TestForcedArgsNumbersAndNilArgs(t *testing.T) {
	engine := fixedDecision{Kind: broker.DecisionAllow, Obligations: broker.Obligations{ForcedArgs: map[string]any{"limit": float64(100)}}}
	next := func(context.Context, *broker.Call) (*broker.Result, error) { return &broker.Result{}, nil }
	h := Middleware(engine, nil)(next)
	if _, err := h(t.Context(), &broker.Call{Access: broker.AccessWrite}); err != nil {
		t.Fatalf("nil args: %v", err)
	}
	args := map[string]any{}
	args["limit"] = json.Number("100")
	if _, err := h(t.Context(), &broker.Call{Access: broker.AccessWrite, Executing: true, Args: args}); err != nil {
		t.Fatalf("json.Number forced arg rejected on execution: %v", err)
	}
	args["limit"] = float64(101)
	if _, err := h(t.Context(), &broker.Call{Access: broker.AccessWrite, Executing: true, Args: args}); err == nil {
		t.Fatal("changed forced arg accepted")
	}
}

func TestCustomPackageDepthAndMissingDecision(t *testing.T) {
	deep := Source{Modules: map[string]string{"x.rego": "package airlock.custom.team.sub\nimport rego.v1\ndecision := {\"decision\": \"deny\", \"reasons\": [\"x\"], \"obligations\": {}}\n"}}
	if _, err := Compile(t.Context(), nil, deep); err == nil {
		t.Fatal("nested custom package accepted")
	}
	missing := Source{Modules: map[string]string{"x.rego": "package airlock.custom.team\nimport rego.v1\ndecision := {\"decision\": \"deny\", \"reasons\": [\"x\"], \"obligations\": {}} if input.never\n"}}
	compiled, err := Compile(t.Context(), nil, missing)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.customs) != 1 || compiled.customs[0] != "team" {
		t.Fatalf("custom packages not tracked: %v", compiled.customs)
	}
}
