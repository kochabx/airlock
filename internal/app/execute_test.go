package app

import (
	"github.com/kochabx/airlock/internal/storage/sqlstore"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/controlplane"
)

// TestAutoExecuteAfterApproval: with approval.autoExecute the reviewer's
// approval starts execution in the background; the agent only polls
// gateway.plan_status, and a late execute_plan does not run it twice.
func TestAutoExecuteAfterApproval(t *testing.T) {
	t.Run("user", func(t *testing.T) { testAutoExecuteAfterApproval(t, false, false) })
	t.Run("service", func(t *testing.T) { testAutoExecuteAfterApproval(t, true, false) })
	t.Run("user recovery", func(t *testing.T) { testAutoExecuteAfterApproval(t, false, true) })
	t.Run("service recovery", func(t *testing.T) { testAutoExecuteAfterApproval(t, true, true) })
}

func testAutoExecuteAfterApproval(t *testing.T, service, recoverApproved bool) {
	t.Helper()
	cfg, err := controlplane.Load("testdata/stdio/airlock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Path = ""
	cfg.Storage = controlplane.Storage{Memory: true} // development mode: no enrolled TOTP
	t.Setenv("AIRLOCK_TEST_CHILD_MARKER", filepath.Join(t.TempDir(), "closed"))
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	cfg.Upstreams["k8s"] = controlplane.Upstream{Transport: "stdio", Container: &controlplane.Container{Image: "mock/k8s:latest", Args: []string{"-test.run=^TestMCPChild$"}}}
	cfg.Approval.AutoExecute = !service
	if service {
		cfg.Storage = controlplane.Storage{Path: filepath.Join(t.TempDir(), "plans.db")}
		t.Setenv("AIRLOCK_TEST_PLANS_KEY", strings.Repeat("ab", 32))
		cfg.SecretKey = controlplane.SecretFromEnv("AIRLOCK_TEST_PLANS_KEY")
		cfg.Roles["deployer"] = controlplane.Role{Enabled: true, Permissions: []iam.RolePermission{{Kind: "tool", Match: []string{"k8s.scale"}}}}
	}
	cfg.PublicURL = "https://airlock.example"
	if !service {
		cfg.Approval.AlwaysReviewSubjects = []string{cfg.Stdio.Principal}
	}
	gw, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	seedTestTools(t, gw, testToolSeed{
		Upstream:    "k8s",
		Downstream:  "scale_deployment",
		Description: "Scale a deployment.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"namespace": map[string]any{"type": "string"}}},
		Spec:        brokercp.ToolSpec{ExposedName: "k8s.scale", Access: "write", Impact: "Changes replica count.", Scope: "namespace"},
	})
	requester := gw.Principal
	reviewer := broker.Principal{Subject: "alice", SystemRoles: []string{iam.RoleApprover}}
	var code string
	if service {
		u, err := gw.Accounts.CreateService(t.Context(), "multica", sqlstore.Profile{
			Roles: []string{"deployer"},
		}, false)
		if err != nil {
			t.Fatal(err)
		}
		_, raw, err := gw.Accounts.IssueToken(t.Context(), u.Username, "multica", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		agent, _ := Authenticators(cfg, gw.Accounts)
		requester, err = agent.Authenticate(t.Context(), raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		reviewer.SystemRoles = []string{iam.RoleApprover}

		key := []byte("12345678901234567890")
		if _, _, err := gw.Accounts.Create(t.Context(), reviewer.Subject, sqlstore.Profile{SystemRoles: reviewer.SystemRoles}); err != nil {
			t.Fatal(err)
		}
		if err := gw.Accounts.EnrollTOTP(t.Context(), reviewer.Subject, key); err != nil {
			t.Fatal(err)
		}
		code = totpNow(key)
	}
	run := func(name, raw string) (*broker.Result, error) {
		return gw.Pipeline.Execute(t.Context(), &broker.Call{Kind: "tool", Name: name, RawArgs: []byte(raw), Timestamp: time.Now(), Principal: requester})
	}
	planned, err := run("k8s.scale", `{"namespace":"orders"}`)
	if err != nil || planned.Outcome != "planned" || planned.Data.(map[string]any)["requires_approval"] != true {
		t.Fatalf("plan: %+v %v", planned, err)
	}
	data := planned.Data.(map[string]any)
	id := data[broker.PlanIDArg].(string)
	if data["next_action"] != "wait_for_approval" || data["execution_mode"] != "automatic" || strings.Contains(planned.Text, broker.ExecutePlanTool) {
		t.Fatalf("automatic approval guidance: %v %s", data, planned.Text)
	}
	if got, want := data["review_url"], cfg.ReviewURL()+"?plan="+id; got != want {
		t.Fatalf("review link = %v, want %s", got, want)
	}
	if _, err := gw.GrantDesk().RequestGrant(t.Context(), broker.GrantRequest{
		Upstreams: []string{"k8s"}, TTLSeconds: 600, Reason: "test",
	}, requester); err == nil {
		t.Fatal("shared subject was allowed to request JIT")
	}
	if _, err := run(broker.ExecutePlanTool, `{"plan_id":"`+id+`"}`); err == nil {
		t.Fatal("plan executed before approval")
	}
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
	if service {
		outside := reviewer
		outside.AllowedScopes = map[string][]string{"namespace": {"payments"}}
		if _, err := gw.Desk().View(t.Context(), id, outside); err == nil {
			t.Fatal("reviewer outside the plan scope could view it")
		}
		reviewer.AllowedScopes = map[string][]string{"namespace": {"orders"}}
		if err := gw.Desk().Approve(t.Context(), id, reviewer, ""); err == nil {
			t.Fatal("service plan approved without a TOTP")
		}
	}
	desk := gw.Desk()
	if recoverApproved {
		desk.OnApproved = nil
	}
	if err := desk.Approve(t.Context(), id, reviewer, code); err != nil {
		t.Fatal(err)
	}
	if recoverApproved {
		if s := status(); s["next_action"] != "wait_for_result" {
			t.Fatalf("approved plan guidance: %v", s)
		}
		if service {
			gw.runApprovedServicePlans(t.Context())
		} else {
			gw.runApprovedPlans(t.Context(), plans.Filter{State: plans.Approved, WithRequester: true})
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for status()["state"] != "succeeded" {
		if time.Now().After(deadline) {
			t.Fatalf("plan not executed in the background: %v", status())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if s := status(); !strings.Contains(s["summary"].(string), "fixture result") || s["approvals"] != 1 || s["next_action"] != "done" {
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
	plan, err := gw.Plans.Create(t.Context(), plans.Plan{Owner: "sre-bot", Tool: "ops.run", NeedsApproval: true, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Plans.Approve(t.Context(), plan.ID, plans.Reviewer{Subject: "alice", SystemRoles: []string{iam.RoleApprover}}); err != nil {
		t.Fatal(err)
	}
	if err := gw.executePlan(t.Context(), plan.ID); err != nil {
		t.Fatal(err)
	}
	got, err := gw.Plans.Get(t.Context(), plan.ID)
	if err != nil || got.State != plans.Failed || approval.Summary(got.Result) == "" {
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
	plan, err := gw.Plans.Create(t.Context(), plans.Plan{Owner: requester.Subject, Tool: "ops.run", NeedsApproval: true, Expires: time.Now().Add(time.Hour), Requester: &requester})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Plans.Approve(t.Context(), plan.ID, plans.Reviewer{Subject: "alice", SystemRoles: []string{iam.RoleApprover}}); err != nil {
		t.Fatal(err)
	}
	// Spend the principal's only token for this second.
	_, _ = gw.Pipeline.Execute(t.Context(), &broker.Call{Kind: "tool", Name: broker.PlanStatusTool, RawArgs: []byte(`{"plan_id":"` + plan.ID + `"}`), Timestamp: time.Now(), Principal: requester})
	if err := gw.executePlan(t.Context(), plan.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := gw.Plans.Get(t.Context(), plan.ID); err != nil || got.State != plans.Approved {
		t.Fatalf("rate-limited plan should stay approved: %v %v", got.State, err)
	}
}
