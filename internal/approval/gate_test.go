package approval

import (
	"context"
	"errors"
	"testing"
	"time"

	"airlock/internal/broker"
)

// pipeline builds Load -> fixed policy -> Gate -> terminal, mirroring the gateway order.
func pipeline(store Store, decision *broker.Decision, intent func(context.Context, *broker.Call) error, launches *int) *broker.Pipeline {
	binding := broker.BindingMeta{Name: "awx.deploy", Access: broker.AccessWrite, Impact: "deploy", Fingerprint: "fp"}
	resolve := func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			call.Binding, call.Access, call.Decision = binding, binding.Access, *decision
			return next(ctx, call)
		}
	}
	terminal := func(_ context.Context, call *broker.Call) (*broker.Result, error) {
		if call.Args["release"] != "v1" {
			return nil, errors.New("unexpected approved action")
		}
		*launches++
		call.ExecutionID = "42"
		return &broker.Result{Data: map[string]any{"job_id": 42}, Trusted: true, Outcome: "submitted"}, nil
	}
	return broker.NewPipeline(terminal, Load(store), resolve, Gate(store, intent, nil, "", nil))
}

func call(name, raw string) *broker.Call {
	return &broker.Call{Name: name, RawArgs: []byte(raw), Args: map[string]any{"release": "v1"}, Timestamp: time.Now(), Principal: broker.Principal{Subject: "agent"}}
}

func TestPlanApprovalExecutionAndAudit(t *testing.T) {
	store := NewMemory()
	decision := broker.Decision{Kind: broker.DecisionRequireApproval, PolicyVersion: "v1"}
	intentOK := func(context.Context, *broker.Call) error { return nil }
	launches := 0
	p := pipeline(store, &decision, intentOK, &launches)

	planned, err := p.Execute(t.Context(), call("awx.deploy", `{"release":"v1"}`))
	if err != nil || planned.Outcome != "planned" {
		t.Fatalf("plan not created: %v %v", planned, err)
	}
	id := planned.Data.(map[string]any)["plan_id"].(string)
	execute := func(p *broker.Pipeline) (*broker.Result, error) {
		return p.Execute(t.Context(), call(broker.ExecutePlanTool, `{"plan_id":"`+id+`"}`))
	}
	if _, err := execute(p); err == nil || launches != 0 {
		t.Fatal("unapproved plan launched")
	}
	if _, err := store.Approve(t.Context(), id, Reviewer{Subject: "reviewer"}); err != nil {
		t.Fatal(err)
	}
	blocked := pipeline(store, &decision, func(context.Context, *broker.Call) error { return errors.New("sink down") }, &launches)
	if _, err := execute(blocked); err == nil || launches != 0 {
		t.Fatal("plan launched without intent audit")
	}
	drifted := decision
	drifted.PolicyVersion = "v2"
	if _, err := execute(pipeline(store, &drifted, intentOK, &launches)); err == nil || launches != 0 {
		t.Fatal("plan launched after policy version changed")
	}
	first, err := execute(p)
	if err != nil || first.Outcome != "submitted" {
		t.Fatalf("first execution: %v %v", first, err)
	}
	second, err := execute(p)
	if err != nil || second.Outcome != "already_submitted" || launches != 1 {
		t.Fatalf("expected one launch, got %d (%v, %v)", launches, second, err)
	}
	if second.Data.(map[string]any)["job_id"] != 42 {
		t.Fatalf("repeat submission lost the result: %v", second.Data)
	}
}

func TestExecutePlanRejectsBadInput(t *testing.T) {
	store := NewMemory()
	decision := broker.Decision{Kind: broker.DecisionAllow, PolicyVersion: "v1"}
	launches := 0
	p := pipeline(store, &decision, func(context.Context, *broker.Call) error { return nil }, &launches)
	for _, raw := range []string{`{}`, `{"plan_id":"x"}`, `{"plan_id":"00000000-0000-0000-0000-000000000000"}`, `{"plan_id":"a","extra":1}`} {
		if _, err := p.Execute(t.Context(), call(broker.ExecutePlanTool, raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	planned, _ := p.Execute(t.Context(), call("awx.deploy", `{}`))
	id := planned.Data.(map[string]any)["plan_id"].(string)
	other := call(broker.ExecutePlanTool, `{"plan_id":"`+id+`"}`)
	other.Principal.Subject = "intruder"
	if _, err := p.Execute(t.Context(), other); err == nil || launches != 0 {
		t.Fatal("another principal executed the plan")
	}
}

func TestQuorumAndDryRun(t *testing.T) {
	store := NewMemory()
	decision := broker.Decision{Kind: broker.DecisionAllow, PolicyVersion: "v1", Obligations: broker.Obligations{ApprovalQuorum: 2, ApproverRoles: []string{"sre"}, DryRunFirst: true}}
	launches := 0
	binding := broker.BindingMeta{Name: "k8s.scale", Access: broker.AccessWrite, Impact: "scale", Fingerprint: "fp"}
	resolve := func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			call.Binding, call.Access, call.Decision = binding, binding.Access, decision
			return next(ctx, call)
		}
	}
	terminal := func(context.Context, *broker.Call) (*broker.Result, error) {
		launches++
		return &broker.Result{Data: map[string]any{"ok": true}, Trusted: true}, nil
	}
	intent := func(context.Context, *broker.Call) error { return nil }
	noPreview := broker.NewPipeline(terminal, Load(store), resolve, Gate(store, intent, nil, "", nil))
	if _, err := noPreview.Execute(t.Context(), call("k8s.scale", `{}`)); err == nil {
		t.Fatal("dryRunFirst accepted without a dry run")
	}
	preview := func(context.Context, *broker.Call) (string, error) { return "replicas: 2 -> 5", nil }
	p := broker.NewPipeline(terminal, Load(store), resolve, Gate(store, intent, preview, "", nil))
	planned, err := p.Execute(t.Context(), call("k8s.scale", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	data := planned.Data.(map[string]any)
	id := data["plan_id"].(string)
	if data["dry_run"] != "replicas: 2 -> 5" || data["approvals_required"] != 2 || data["requires_approval"] != true {
		t.Fatalf("plan missing quorum or preview: %v", data)
	}
	if _, err := store.Approve(t.Context(), id, Reviewer{Subject: "dev", Roles: []string{"dev"}}); !errors.Is(err, ErrRole) {
		t.Fatalf("reviewer without role approved: %v", err)
	}
	if _, err := store.Approve(t.Context(), id, Reviewer{Subject: "alice", Roles: []string{"sre"}}); err != nil {
		t.Fatal(err)
	}
	exec := func() error {
		_, err := p.Execute(t.Context(), call(broker.ExecutePlanTool, `{"plan_id":"`+id+`"}`))
		return err
	}
	if exec() == nil || launches != 0 {
		t.Fatal("plan ran with one of two approvals")
	}
	if _, err := store.Approve(t.Context(), id, Reviewer{Subject: "alice", Roles: []string{"sre"}}); err == nil {
		t.Fatal("same reviewer counted twice")
	}
	if _, err := store.Approve(t.Context(), id, Reviewer{Subject: "bob", Roles: []string{"sre"}}); err != nil {
		t.Fatal(err)
	}
	if err := exec(); err != nil || launches != 1 {
		t.Fatalf("approved plan did not run: %v", err)
	}
}

// TestBreakGlassSatisfiesQuorum: a break-glass approval stands in for the
// quorum the policy demands, but only for the exact plan that was approved.
func TestBreakGlassSatisfiesQuorum(t *testing.T) {
	store := NewMemory()
	decision := broker.Decision{Kind: broker.DecisionRequireApproval, PolicyVersion: "v1", Obligations: broker.Obligations{ApprovalQuorum: 2}}
	intent := func(context.Context, *broker.Call) error { return nil }
	launches := 0
	p := pipeline(store, &decision, intent, &launches)
	plan := func() string {
		planned, err := p.Execute(t.Context(), call("awx.deploy", `{"release":"v1"}`))
		if err != nil {
			t.Fatal(err)
		}
		return planned.Data.(map[string]any)["plan_id"].(string)
	}
	execute := func(id string) error {
		_, err := p.Execute(t.Context(), call(broker.ExecutePlanTool, `{"plan_id":"`+id+`"}`))
		return err
	}

	single := plan()
	if _, err := store.Approve(t.Context(), single, Reviewer{Subject: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := execute(single); !errors.Is(err, broker.ErrAwaitingApproval) || launches != 0 {
		t.Fatalf("one approval met a quorum of two: %v", err)
	}

	urgent := plan()
	if _, err := store.BreakGlass(t.Context(), urgent, Reviewer{Subject: "oncall"}, "SEV1"); err != nil {
		t.Fatal(err)
	}
	drifted := decision
	drifted.PolicyVersion = "v2"
	if _, err := pipeline(store, &drifted, intent, &launches).Execute(t.Context(), call(broker.ExecutePlanTool, `{"plan_id":"`+urgent+`"}`)); err == nil || errors.Is(err, broker.ErrAwaitingApproval) || launches != 0 {
		t.Fatal("break-glass plan ran after it drifted")
	}
	if err := execute(urgent); err != nil || launches != 1 {
		t.Fatalf("break-glass plan did not run: %v (launches %d)", err, launches)
	}
}
