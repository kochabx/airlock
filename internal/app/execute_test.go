package app

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"airlock/internal/approval"
	"airlock/internal/audit"
	"airlock/internal/broker"
	"airlock/internal/controlplane"
)

// TestAutoExecuteAfterApproval: with approval.autoExecute the reviewer's
// approval starts execution in the background; the agent only polls
// gateway.plan_status, and a late execute_plan does not run it twice.
func TestAutoExecuteAfterApproval(t *testing.T) {
	cfg, err := controlplane.Load("../../examples/local-stdio/airlock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AIRLOCK_TEST_CHILD_MARKER", filepath.Join(t.TempDir(), "closed"))
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	cfg.Upstreams["k8s"] = controlplane.Upstream{Command: executable, Args: []string{"-test.run=^TestMCPChild$"}, PassEnv: []string{"AIRLOCK_TEST_CHILD_MARKER", "GORACE"}}
	cfg.Tools = append(cfg.Tools, controlplane.Tool{
		Name: "k8s.scale", Description: "Scale a deployment.", Upstream: "k8s", Tool: "scale_deployment", Access: "write", Impact: "Changes replica count.", Approval: true,
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"namespace": map[string]any{"type": "string"}}, "additionalProperties": false},
	})
	cfg.Approval.AutoExecute = true
	gw, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	run := func(name, raw string) (*broker.Result, error) {
		return gw.Pipeline.Execute(t.Context(), &broker.Call{Kind: "tool", Name: name, RawArgs: []byte(raw), Timestamp: time.Now(), Principal: gw.Principal})
	}
	planned, err := run("k8s.scale", `{"namespace":"orders"}`)
	if err != nil || planned.Outcome != "planned" || planned.Data.(map[string]any)["requires_approval"] != true {
		t.Fatalf("plan: %+v %v", planned, err)
	}
	id := planned.Data.(map[string]any)["plan_id"].(string)
	status := func() map[string]any {
		t.Helper()
		result, err := run(broker.PlanStatusTool, `{"plan_id":"`+id+`"}`)
		if err != nil {
			t.Fatal(err)
		}
		return result.Data.(map[string]any)
	}
	if s := status(); s["state"] != "planned" || s["approvals"] != 0 {
		t.Fatalf("status before approval: %v", s)
	}
	if err := gw.Desk().Approve(t.Context(), id, broker.Principal{Subject: "alice"}, ""); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for status()["state"] != "succeeded" {
		if time.Now().After(deadline) {
			t.Fatalf("plan not executed in the background: %v", status())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if s := status(); !strings.Contains(s["summary"].(string), "fixture result") || s["approvals"] != 1 {
		t.Fatalf("status after execution: %v", s)
	}
	again, err := run(broker.ExecutePlanTool, `{"plan_id":"`+id+`"}`)
	if err != nil || again.Outcome != "already_submitted" {
		t.Fatalf("late execute_plan: %+v %v", again, err)
	}
	// Another principal cannot read the plan.
	if _, err := gw.Pipeline.Execute(t.Context(), &broker.Call{Kind: "tool", Name: broker.PlanStatusTool, RawArgs: []byte(`{"plan_id":"` + id + `"}`), Timestamp: time.Now(), Principal: broker.Principal{Subject: "intruder"}}); err == nil {
		t.Fatal("plan_status leaked a plan to another principal")
	}
}

// TestBackgroundExecutionAbortsWithoutRequester: a plan created before
// requesters were recorded fails instead of running as nobody.
func TestBackgroundExecutionAbortsWithoutRequester(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	gw, _, _ := start(t, path)
	plan, err := gw.Plans.Create(approval.Plan{Owner: "sre-bot", Tool: "ops.run", NeedsApproval: true, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Plans.Approve(plan.ID, approval.Reviewer{Subject: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := gw.executePlan(t.Context(), plan.ID); err != nil {
		t.Fatal(err)
	}
	got, err := gw.Plans.Get(plan.ID)
	if err != nil || got.State != approval.Failed || approval.Summary(got.Result) == "" {
		t.Fatalf("plan %+v %v", got, err)
	}
}

// TestBackgroundExecutionKeepsPlanOnTransientRejection: a rate limit (or
// any other retryable refusal) before the claim leaves the approved plan
// executable instead of failing it for good.
func TestBackgroundExecutionKeepsPlanOnTransientRejection(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("limits:\n  perPrincipal: 1\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	gw, _, _ := start(t, path)
	requester := gw.Principal
	plan, err := gw.Plans.Create(approval.Plan{Owner: requester.Subject, Tool: "ops.run", NeedsApproval: true, Expires: time.Now().Add(time.Hour), Requester: &requester})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Plans.Approve(plan.ID, approval.Reviewer{Subject: "alice"}); err != nil {
		t.Fatal(err)
	}
	// Spend the principal's only token for this second.
	_, _ = gw.Pipeline.Execute(t.Context(), &broker.Call{Kind: "tool", Name: broker.PlanStatusTool, RawArgs: []byte(`{"plan_id":"` + plan.ID + `"}`), Timestamp: time.Now(), Principal: requester})
	if err := gw.executePlan(t.Context(), plan.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := gw.Plans.Get(plan.ID); err != nil || got.State != approval.Approved {
		t.Fatalf("rate-limited plan should stay approved: %v %v", got.State, err)
	}
}
