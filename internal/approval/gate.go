package approval

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"github.com/kochabx/airlock/internal/broker/plans"
	"log/slog"
	"strings"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"
)

const defaultTTL = 10 * time.Minute

// Engine creates, claims and completes plans on top of a Store.
type Engine struct {
	Store plans.Store
}

func planHash(call *broker.Call, policyVersion string) (string, error) {
	target := call.Binding.Fingerprint
	if call.TargetFingerprint != "" {
		target += ":" + call.TargetFingerprint
	}
	return plans.Hash(call.Binding.Name, call.Args, target, policyVersion)
}

func planTTL(call *broker.Call) time.Duration {
	if seconds := call.Decision.Obligations.PlanTTLSeconds; seconds > 0 &&
		time.Duration(seconds)*time.Second < defaultTTL {
		return time.Duration(seconds) * time.Second
	}
	return defaultTTL
}

func (e Engine) CreatePlan(ctx context.Context, call *broker.Call, dryRunDiff string) (string, error) {
	hash, err := planHash(call, call.Decision.PolicyVersion)
	if err != nil {
		return "", err
	}
	o := call.Decision.Obligations
	reviewScopes := map[string][]string{}
	if upstream := plans.CallUpstream(call); upstream != "" {
		reviewScopes["upstream"] = []string{upstream}
	}
	if scope := call.Binding.Scope; broker.IsScoped(scope) {
		reviewScopes[scope] = plans.CallScopeValues(call)
	}
	plan, err := e.Store.Create(ctx, plans.Plan{
		TraceID: call.TraceID, Owner: call.Principal.Subject, Tool: call.Binding.Name, Impact: call.Binding.Impact, Args: call.Args,
		Hash: hash, PolicyVersion: call.Decision.PolicyVersion, Expires: call.Timestamp.Add(planTTL(call)),
		NeedsApproval: call.Decision.Kind == broker.DecisionRequireApproval || o.ApprovalQuorum > 1 ||
			len(o.ApproverRoles) > 0,
		Quorum: max(
			1,
			o.ApprovalQuorum,
		), ApproverRoles: o.ApproverRoles, DryRun: dryRunDiff, Connector: call.Binding.Connector, ReviewScopes: reviewScopes,
		Requester: requester(call.Principal),
	})
	return plan.ID, err
}

// requester keeps the identity without the session it was created in.
func requester(p broker.Principal) *broker.Principal {
	p.SessionID, p.EphemeralSession = "", false
	return &p
}

func (e Engine) ClaimAndVerify(ctx context.Context, planID string, call *broker.Call, currentPolicyVersion string) error {
	hash, err := planHash(call, currentPolicyVersion)
	if err != nil {
		return err
	}
	_, err = e.Store.Claim(ctx, planID, call.Principal.Subject, hash)
	return err
}

func (e Engine) Complete(ctx context.Context, planID string, c broker.Completion) error {
	return e.Store.Complete(ctx, planID, plans.State(c.State), c.ExecutionID, c.Data)
}

// Load turns a gateway.execute_plan call into a call for the planned tool, so
// the rest of the pipeline re-resolves, re-validates and re-authorizes it.
func Load(store plans.Store, auto ExecutionAdvice) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			if call.Name != broker.ExecutePlanTool && call.Name != broker.PlanStatusTool {
				return next(ctx, call)
			}
			var request struct {
				ID string `json:"plan_id"`
			}
			if err := json.Unmarshal(call.RawArgs, &request, json.RejectUnknownMembers(true)); err != nil {
				return nil, broker.Deny(broker.OutcomeRejected, "invalid_plan", "invalid plan ID")
			}
			if _, err := uuid.Parse(request.ID); err != nil {
				return nil, broker.Deny(broker.OutcomeRejected, "invalid_plan", "invalid plan ID")
			}
			plan, err := store.Get(ctx, request.ID)
			if err != nil || plan.Owner != call.Principal.Subject {
				return nil, broker.Deny(broker.OutcomeRejected, "invalid_plan", "plan unavailable")
			}
			if call.Name == broker.PlanStatusTool {
				// The owner reading its own plan needs no policy decision.
				call.PlanID = plan.ID
				call.Decision = broker.Decision{Kind: broker.DecisionAllow, Reasons: []string{"plan_owner"}}
				data := Status(plan)
				data["next_action"] = auto.nextAction(plan)
				return &broker.Result{Data: data, Trusted: true}, nil
			}
			call.PlanID, call.Executing, call.Approved = plan.ID, true, plan.State == plans.Approved ||
				len(plan.Approvals) > 0
			call.Name, call.Args = plan.Tool, plan.Args
			return next(ctx, call)
		}
	}
}

// DryRun previews a write call; it returns an error when the connector
// cannot preview, so dryRunFirst fails closed.
type DryRun func(ctx context.Context, call *broker.Call) (string, error)

// Gate turns authorized write calls into plans and runs claimed plans exactly
// once. intent is written to the audit trail before a plan is claimed.
func Gate(
	store plans.Store,
	intent func(context.Context, *broker.Call) error,
	dryRun DryRun,
	reviewURL string,
	logger *slog.Logger,
	auto ExecutionAdvice,
) broker.Middleware {
	if logger == nil {
		logger = slog.Default()
	}
	engine := Engine{Store: store}
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			if call.Access != broker.AccessWrite {
				if call.Executing {
					return nil, broker.Reject(broker.OutcomeRejected, broker.MessagePlanNotAuthorized)
				}
				return next(ctx, call)
			}
			if call.Executing {
				return execute(ctx, call, store, engine, intent, next, logger)
			}
			diff := ""
			if call.Decision.Obligations.DryRunFirst {
				var err error
				if dryRun == nil {
					err = errors.New("no dry run")
				} else {
					diff, err = dryRun(ctx, call)
				}
				if err != nil {
					return nil, broker.Deny(
						broker.OutcomeRejected,
						"dry_run_unavailable",
						"this change requires a dry run, which failed or is not supported",
					)
				}
			}
			id, err := engine.CreatePlan(ctx, call, diff)
			if err != nil {
				return nil, broker.Reject(broker.OutcomeRejected, "could not create plan")
			}
			plan, err := store.Get(ctx, id)
			if err != nil {
				return nil, broker.Reject(broker.OutcomeRejected, "could not create plan")
			}
			call.PlanID = id
			data := map[string]any{
				broker.PlanIDArg:     id,
				"impact":             plan.Impact,
				"requires_approval":  plan.NeedsApproval,
				"approvals_required": plan.Quorum,
				"expires":            plan.Expires,
				"next_action":        auto.nextAction(plan),
				"execution_mode":     "manual",
			}
			if plan.NeedsApproval {
				if auto.background(plan) {
					data["execution_mode"] = "automatic"
				}
				base := reviewURL
				if base == "" {
					base = call.Principal.ConsoleURL
				}
				if link := ReviewLink(base, id); link != "" {
					data["review_url"] = link
				}
			}
			if diff != "" {
				data["dry_run"] = diff
			}
			return &broker.Result{Data: data, Text: planText(data), Trusted: true, Outcome: broker.OutcomePlanned}, nil
		}
	}
}

func execute(
	ctx context.Context,
	call *broker.Call,
	store plans.Store,
	engine Engine,
	intent func(context.Context, *broker.Call) error,
	next broker.Handler,
	logger *slog.Logger,
) (*broker.Result, error) {
	plan, err := store.Get(ctx, call.PlanID)
	if err != nil {
		return nil, broker.Reject(broker.OutcomeRejected, "plan unavailable")
	}
	switch {
	case plan.State == plans.Failed:
		// Replaying a failed plan must not read as a submitted change.
		call.ExecutionID = plan.ExecutionID
		message := "plan already ran and failed"
		if summary := Summary(plan.Result); summary != "" {
			message += ": " + summary
		}
		return nil, broker.Reject(broker.OutcomeRejected, message)
	case plan.State == plans.Succeeded, plan.State.Claimed() && plan.ExecutionID != "":
		call.ExecutionID = plan.ExecutionID
		return &broker.Result{Data: plan.Result, Trusted: true, Outcome: broker.OutcomeAlreadySubmitted}, nil
	case plan.State.Claimed():
		return nil, broker.Reject(broker.OutcomeRejected, "plan already claimed")
	}
	// The current decision may demand approval the plan did not need when it
	// was created. A break-glass approval stands in for the quorum; the plan
	// hash below still binds it to exactly what was approved.
	o := call.Decision.Obligations
	needs := plan.NeedsApproval || call.Decision.Kind == broker.DecisionRequireApproval ||
		o.ApprovalQuorum > max(1, plan.Quorum)
	if needs && (plan.State != plans.Approved || (!plan.BreakGlass && len(plan.Approvals) < max(1, o.ApprovalQuorum))) {
		return nil, &broker.Rejection{
			Outcome: broker.OutcomeRejected,
			Message: broker.MessagePlanNotAuthorized,
			Err:     broker.ErrAwaitingApproval,
		}
	}
	hash, err := planHash(call, call.Decision.PolicyVersion)
	if err != nil || hash != plan.Hash {
		return nil, broker.Deny(broker.OutcomeRejected, "plan_drift", broker.MessagePlanNotAuthorized)
	}
	if err := intent(ctx, call); err != nil {
		return nil, broker.Reject(broker.OutcomeRejected, "audit unavailable")
	}
	if err := engine.ClaimAndVerify(ctx, call.PlanID, call, call.Decision.PolicyVersion); err != nil {
		return nil, broker.Reject(broker.OutcomeRejected, "plan cannot be claimed")
	}
	result, err := next(ctx, call)
	if err != nil {
		// The downstream may have acted; leave the outcome for reconciliation,
		// keeping why the call failed so an operator can settle it.
		cause := broker.Outcome(nil, err)
		var rejection *broker.Rejection
		if errors.As(err, &rejection) && rejection.Reason != "" {
			cause = rejection.Reason
		}
		message := broker.PublicMessage(err)
		logger.WarnContext(ctx, "plan execution failed; outcome unknown until reconciled",
			"plan", call.PlanID, "tool", call.Name, "cause", cause, "message", message, "error", err)
		recordOutcome(ctx, engine, logger, call, broker.Completion{
			State: string(plans.Unknown), ExecutionID: call.ExecutionID,
			Data: map[string]any{"error": cause, "message": message},
		})
		if rejection != nil && rejection.Outcome == broker.OutcomeSchemaPaused {
			return nil, err
		}
		return nil, &broker.Rejection{
			Outcome: broker.OutcomeLaunchUnknown,
			Reason:  cause,
			Message: "execution failed or status unknown: " + message,
			Err:     err,
		}
	}
	// Egress runs inside the gate, so the stored result is already filtered.
	recordOutcome(ctx, engine, logger, call,
		broker.Completion{State: string(plans.Succeeded), ExecutionID: call.ExecutionID, Data: result.Data})
	return result, nil
}

// outcomeTimeout bounds recording a plan outcome after the caller left.
const outcomeTimeout = 15 * time.Second

// recordOutcome stores how a claimed plan ended. It must land even when the
// caller has gone (a cancelled request is often why the downstream failed),
// so it ignores cancellation; a plan whose outcome cannot be stored stays
// Executing, which only an operator can settle, so the failure is logged.
func recordOutcome(ctx context.Context, engine Engine, logger *slog.Logger, call *broker.Call, c broker.Completion) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), outcomeTimeout)
	defer cancel()
	if err := engine.Complete(ctx, call.PlanID, c); err != nil {
		logger.ErrorContext(ctx, "plan outcome not recorded; plan stays executing",
			"plan", call.PlanID, "state", c.State, "execution", call.ExecutionID, "error", err)
	}
}

// planText leads a plan that waits for approval with a notice the agent
// shows the user as is, so the review link stands out instead of being
// folded into a sentence; the plan fields follow as JSON for the agent.
func planText(data map[string]any) string {
	raw, _ := json.Marshal(data, json.Deterministic(true))
	if data["requires_approval"] != true {
		return string(raw)
	}
	var b strings.Builder
	b.WriteString("请把下面的引用块原样展示给用户（保留格式，不要改写或并入句子）：\n\n")
	b.WriteString("> **🔒 需要审批 · 操作尚未执行**\n>\n")
	if impact, _ := data["impact"].(string); impact != "" {
		fmt.Fprintf(&b, "> **影响**：%s\n", impact)
	}
	fmt.Fprintf(&b, "> **审批**：需 %v 人批准", data["approvals_required"])
	if expires, ok := data["expires"].(time.Time); ok {
		if left := time.Until(expires).Round(time.Minute); left > 0 {
			fmt.Fprintf(&b, "，%d 分钟内有效", int(left.Minutes()))
		}
	}
	fmt.Fprintf(&b, "\n> **计划**：`%v`\n>\n", data[broker.PlanIDArg])
	if link, ok := data["review_url"].(string); ok {
		fmt.Fprintf(&b, "> 🔗 **[打开审批页面](%s)**\n>\n", link)
	} else {
		b.WriteString("> 🔗 请在 Airlock 控制台的审批中心批准\n>\n")
	}
	b.WriteString("> 批准后回复我，我会确认结果并继续。\n\n")
	if data["execution_mode"] == "automatic" {
		fmt.Fprintf(&b, "批准后由网关执行。任务需要结果时用 %s 查询一次，仍待处理时等待。\n", broker.PlanStatusTool)
	} else {
		fmt.Fprintf(&b, "用户确认批准后，直接用 %s 执行计划。\n", broker.ExecutePlanTool)
	}
	b.Write(raw)
	return b.String()
}
