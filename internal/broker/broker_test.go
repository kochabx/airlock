package broker

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func trace(name string, order *[]string) Middleware {
	return func(next Handler) Handler {
		return func(ctx context.Context, call *Call) (*Result, error) {
			*order = append(*order, name+">")
			result, err := next(ctx, call)
			*order = append(*order, "<"+name)
			return result, err
		}
	}
}

func TestPipelineOrder(t *testing.T) {
	var order []string
	terminal := func(context.Context, *Call) (*Result, error) {
		order = append(order, "terminal")
		return &Result{}, nil
	}
	p := NewPipeline(terminal, trace("a", &order), trace("b", &order))
	if _, err := p.Execute(t.Context(), &Call{}); err != nil {
		t.Fatal(err)
	}
	want := []string{"a>", "b>", "terminal", "<b", "<a"}
	if !slices.Equal(order, want) {
		t.Fatalf("got %v want %v", order, want)
	}
}

func TestPipelineShortCircuitAndFailClosed(t *testing.T) {
	reached := false
	terminal := func(context.Context, *Call) (*Result, error) {
		reached = true
		return &Result{}, nil
	}
	deny := func(Handler) Handler {
		return func(context.Context, *Call) (*Result, error) {
			return nil, Deny("rejected", "policy", "request denied by policy")
		}
	}
	var seen error
	observe := func(next Handler) Handler {
		return func(ctx context.Context, call *Call) (*Result, error) {
			result, err := next(ctx, call)
			seen = err
			return result, err
		}
	}
	_, err := NewPipeline(terminal, observe, deny).Execute(t.Context(), &Call{})
	if reached || err == nil || !errors.Is(seen, err) {
		t.Fatalf("reached=%v err=%v seen=%v", reached, err, seen)
	}
	if Outcome(nil, err) != "rejected" || PublicMessage(err) != "request denied by policy" {
		t.Fatalf("unexpected outcome %q / %q", Outcome(nil, err), PublicMessage(err))
	}
	if PublicMessage(errors.New("dial tcp 10.0.0.1: refused")) != "internal gateway error" {
		t.Fatal("leaked an internal error to the agent")
	}
}

func TestOutcome(t *testing.T) {
	if Outcome(&Result{}, nil) != "success" || Outcome(&Result{Outcome: "planned"}, nil) != "planned" || Outcome(nil, errors.New("x")) != "error" {
		t.Fatal("unexpected outcome mapping")
	}
}

func TestCompositeValidation(t *testing.T) {
	plan := Composite{Name: "gateway.composite.diagnostic", InputSchema: map[string]any{"type": "object"}, Steps: []CompositeStep{
		{ID: "a", Tool: "read"}, {ID: "b", Tool: "read", DependsOn: []string{"a"}, Arguments: map[string]any{"value": map[string]any{"$ref": "/steps/a/data"}}},
	}}
	tools := map[string]AccessLevel{"read": AccessRead, "write": AccessWrite}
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
