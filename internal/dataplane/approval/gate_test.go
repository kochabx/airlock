package approval

import (
	"context"
	"errors"
	"github.com/kochabx/airlock/internal/broker/plans"

	"github.com/kochabx/airlock/internal/storage/memstore"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

// pipeline builds Load -> fixed policy -> Gate -> terminal, mirroring the gateway order.
func pipeline(store plans.Store, decision *broker.Decision, intent func(context.Context, *broker.Call) error, launches *int) *broker.Pipeline {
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
	return broker.NewPipeline(terminal, Load(store, nil), resolve, Gate(store, intent, nil, "", nil, nil))
}

func call(name, raw string) *broker.Call {
	return &broker.Call{Name: name, RawArgs: []byte(raw), Args: map[string]any{"release": "v1"}, Timestamp: time.Now(), Principal: broker.Principal{Subject: "agent"}}
}

func TestPlanApprovalExecutionAndAudit(t *testing.T) {
	store := memstore.NewPlanStore()
	decision := broker.Decision{Kind: broker.DecisionRequireApproval, PolicyVersion: "v1"}
	intentOK := func(context.Context, *broker.Call) error { return nil }
	launches := 0
	p := pipeline(store, &decision, intentOK, &launches)

	planned, err := p.Execute(t.Context(), call("awx.deploy", `{"release":"v1"}`))
	if err != nil || planned.Outcome != "planned" {
		t.Fatalf("plan not created: %v %v", planned, err)
	}
	data := planned.Data.(map[string]any)
	if data["next_action"] != "wait_for_approval" || data["execution_mode"] != "manual" ||
		!strings.Contains(planned.Text, broker.ExecutePlanTool) || strings.Contains(planned.Text, broker.PlanStatusTool) {
		t.Fatalf("manual approval guidance: %v %s", data, planned.Text)
	}
	id := data["plan_id"].(string)
	execute := func(p *broker.Pipeline) (*broker.Result, error) {
		return p.Execute(t.Context(), call(broker.ExecutePlanTool, `{"plan_id":"`+id+`"}`))
	}
	if _, err := execute(p); err == nil || launches != 0 {
		t.Fatal("unapproved plan launched")
	}
	if _, err := store.Approve(t.Context(), id, plans.Reviewer{Subject: "reviewer", SystemRoles: []string{iam.RoleApprover}}); err != nil {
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
	store := memstore.NewPlanStore()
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
	store := memstore.NewPlanStore()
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
	noPreview := broker.NewPipeline(terminal, Load(store, nil), resolve, Gate(store, intent, nil, "", nil, nil))
	if _, err := noPreview.Execute(t.Context(), call("k8s.scale", `{}`)); err == nil {
		t.Fatal("dryRunFirst accepted without a dry run")
	}
	preview := func(context.Context, *broker.Call) (string, error) { return "replicas: 2 -> 5", nil }
	p := broker.NewPipeline(terminal, Load(store, nil), resolve, Gate(store, intent, preview, "", nil, nil))
	planned, err := p.Execute(t.Context(), call("k8s.scale", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	data := planned.Data.(map[string]any)
	id := data["plan_id"].(string)
	if data["dry_run"] != "replicas: 2 -> 5" || data["approvals_required"] != 2 || data["requires_approval"] != true {
		t.Fatalf("plan missing quorum or preview: %v", data)
	}
	if _, err := store.Approve(t.Context(), id, plans.Reviewer{Subject: "dev", SystemRoles: []string{iam.RoleApprover, "dev"}}); !errors.Is(err, plans.ErrRole) {
		t.Fatalf("reviewer without role approved: %v", err)
	}
	if _, err := store.Approve(t.Context(), id, plans.Reviewer{Subject: "alice", SystemRoles: []string{iam.RoleApprover, "sre"}}); err != nil {
		t.Fatal(err)
	}
	exec := func() error {
		_, err := p.Execute(t.Context(), call(broker.ExecutePlanTool, `{"plan_id":"`+id+`"}`))
		return err
	}
	if exec() == nil || launches != 0 {
		t.Fatal("plan ran with one of two approvals")
	}
	if _, err := store.Approve(t.Context(), id, plans.Reviewer{Subject: "alice", SystemRoles: []string{iam.RoleApprover, "sre"}}); err == nil {
		t.Fatal("same reviewer counted twice")
	}
	if _, err := store.Approve(t.Context(), id, plans.Reviewer{Subject: "bob", SystemRoles: []string{iam.RoleApprover, "sre"}}); err != nil {
		t.Fatal(err)
	}
	if err := exec(); err != nil || launches != 1 {
		t.Fatalf("approved plan did not run: %v", err)
	}
}

// TestBreakGlassSatisfiesQuorum: a break-glass approval stands in for the
// quorum the policy demands, but only for the exact plan that was approved.
func TestBreakGlassSatisfiesQuorum(t *testing.T) {
	store := memstore.NewPlanStore()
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
	if _, err := store.Approve(t.Context(), single, plans.Reviewer{Subject: "alice", SystemRoles: []string{iam.RoleApprover}}); err != nil {
		t.Fatal(err)
	}
	if err := execute(single); !errors.Is(err, broker.ErrAwaitingApproval) || launches != 0 {
		t.Fatalf("one approval met a quorum of two: %v", err)
	}

	urgent := plan()
	if _, err := store.BreakGlass(t.Context(), urgent, plans.Reviewer{Subject: "oncall", SystemRoles: []string{iam.RoleBreakGlass}}, "SEV1"); err != nil {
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

func TestPlanLinksToConsoleWithoutReviewURL(t *testing.T) {
	store := memstore.NewPlanStore()
	decision := broker.Decision{Kind: broker.DecisionRequireApproval, PolicyVersion: "v1"}
	launches := 0
	p := pipeline(store, &decision, func(context.Context, *broker.Call) error { return nil }, &launches)

	c := call("awx.deploy", `{"release":"v1"}`)
	c.Principal.ConsoleURL = "https://gw.example:9443/ui/"
	planned, err := p.Execute(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	data := planned.Data.(map[string]any)
	if want := "https://gw.example:9443/ui/?plan=" + data["plan_id"].(string); data["review_url"] != want {
		t.Fatalf("review_url = %v, want %s", data["review_url"], want)
	}
	planned, err = p.Execute(t.Context(), call("awx.deploy", `{"release":"v1"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := planned.Data.(map[string]any)["review_url"]; ok {
		t.Fatal("review_url without a console or approval.reviewUrl")
	}
}

func TestPlanTextHighlightsReviewLink(t *testing.T) {
	text := planText(map[string]any{
		broker.PlanIDArg: "p1", "requires_approval": true, "approvals_required": 1,
		"expires": time.Now().Add(10 * time.Minute), "review_url": "https://gw/ui/?plan=p1", "impact": "重启一个 Pod",
	})
	if !strings.Contains(text, "> 🔗 **[打开审批页面](https://gw/ui/?plan=p1)**\n") || !strings.Contains(text, "10 分钟内有效") ||
		!strings.Contains(text, "> **影响**：重启一个 Pod\n") ||
		!strings.HasSuffix(text, `"review_url":"https://gw/ui/?plan=p1"}`) {
		t.Fatalf("notice:\n%s", text)
	}
	if text := planText(map[string]any{"requires_approval": false}); text != `{"requires_approval":false}` {
		t.Fatalf("auto-approved plan: %s", text)
	}
}

func TestFailedExecutionKeepsCauseAndStatusIsAllowed(t *testing.T) {
	store := memstore.NewPlanStore()
	decision := broker.Decision{Kind: broker.DecisionRequireApproval, PolicyVersion: "v1"}
	binding := broker.BindingMeta{Name: "awx.deploy", Access: broker.AccessWrite, Impact: "deploy", Fingerprint: "fp"}
	resolve := func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			call.Binding, call.Access, call.Decision = binding, binding.Access, decision
			return next(ctx, call)
		}
	}
	terminal := func(context.Context, *broker.Call) (*broker.Result, error) {
		return nil, broker.Deny(broker.OutcomeDownstreamError, "pod_not_found", "pod restart-demo not found")
	}
	var decided string
	record := func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			result, err := next(ctx, call)
			decided = string(call.Decision.Kind)
			return result, err
		}
	}
	p := broker.NewPipeline(terminal, record, Load(store, nil), resolve,
		Gate(store, func(context.Context, *broker.Call) error { return nil }, nil, "", slog.New(slog.DiscardHandler), nil))
	planned, err := p.Execute(t.Context(), call("awx.deploy", `{"release":"v1"}`))
	if err != nil {
		t.Fatal(err)
	}
	id := planned.Data.(map[string]any)["plan_id"].(string)
	if _, err := store.Approve(t.Context(), id, plans.Reviewer{Subject: "reviewer", SystemRoles: []string{iam.RoleApprover}}); err != nil {
		t.Fatal(err)
	}
	_, err = p.Execute(t.Context(), call(broker.ExecutePlanTool, `{"plan_id":"`+id+`"}`))
	rejection, ok := errors.AsType[*broker.Rejection](err)
	if !ok || rejection.Outcome != broker.OutcomeLaunchUnknown || rejection.Reason != "pod_not_found" {
		t.Fatalf("want unknown outcome with the cause, got %v", err)
	}
	plan, _ := store.Get(t.Context(), id)
	if plan.State != plans.Unknown || plan.Result.(map[string]any)["error"] != "pod_not_found" {
		t.Fatalf("plan %s result %v", plan.State, plan.Result)
	}
	if _, err := p.Execute(t.Context(), call(broker.PlanStatusTool, `{"plan_id":"`+id+`"}`)); err != nil || decided != string(broker.DecisionAllow) {
		t.Fatalf("plan_status decision %q, err %v", decided, err)
	}
	// Once settled as failed, replaying the plan is a rejection that says
	// so, never "already submitted".
	if err := store.Resolve(t.Context(), id, plans.Failed, ""); err != nil {
		t.Fatal(err)
	}
	_, err = p.Execute(t.Context(), call(broker.ExecutePlanTool, `{"plan_id":"`+id+`"}`))
	if rejection, ok := errors.AsType[*broker.Rejection](err); !ok || rejection.Outcome != broker.OutcomeRejected ||
		!strings.Contains(rejection.Message, "failed") {
		t.Fatalf("replayed failed plan: %v", err)
	}
}
