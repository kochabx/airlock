package app

import (
	"context"
	"encoding/json/v2"
	"errors"
	"time"
	"uuid"

	"airlock/internal/approval"
	"airlock/internal/broker"
)

// Desk is the review desk shared by the HTTP API and the Lark card handler.
func (gw *Gateway) Desk() approval.Desk {
	desk := approval.Desk{Store: gw.Plans, TOTP: gw.TOTP}
	desk.OnApproved = func(ctx context.Context, id string) {
		plan, err := gw.Plans.Get(ctx, id)
		if err == nil && gw.autoExecutes(plan) {
			gw.ExecuteApproved(id)
		}
	}
	return desk
}

func (gw *Gateway) autoExecutes(plan approval.Plan) bool {
	return plan.Requester != nil && (gw.cfg.Approval.AutoExecute ||
		plan.Requester.AccountKind == broker.AccountKindService)
}

// GrantDesk issues and revokes JIT access windows.
func (gw *Gateway) GrantDesk() approval.GrantDesk {
	return approval.GrantDesk{
		Store:   gw.Grants,
		TOTP:    gw.TOTP,
		MaxTTL:  time.Duration(gw.cfg.Approval.JITMaxSeconds) * time.Second,
		Options: gw.grantOptions,
	}
}

// planExecutionTimeout bounds one background plan execution.
const planExecutionTimeout = 10 * time.Minute

// ExecuteApproved runs an approved plan in the background as the identity
// that created it, through the full pipeline (policy, plan hash, audit
// intent, CAS claim, egress). The claim is a version CAS in the plan store,
// so a plan runs at most once even when the agent or another replica races.
func (gw *Gateway) ExecuteApproved(planID string) {
	gw.bgMu.Lock()
	defer gw.bgMu.Unlock()
	if gw.bgctx == nil || gw.bgctx.Err() != nil {
		return
	}
	ctx := gw.bgctx
	gw.background.Go(func() {
		if err := gw.executePlan(ctx, planID); err != nil {
			gw.logger.Warn("background plan execution did not run", "plan_id", planID, "error", err)
		}
	})
}

func (gw *Gateway) executePlan(ctx context.Context, planID string) error {
	plan, err := gw.Plans.Get(ctx, planID)
	if err != nil {
		return err
	}
	if plan.Requester == nil {
		_, err := gw.Plans.Abort(
			ctx,
			planID,
			map[string]any{
				"error":   "requester_unknown",
				"message": "the plan has no recorded requester; ask the agent to execute it",
			},
		)
		return err
	}
	principal := *plan.Requester
	if gw.Accounts != nil && principal.AccountKind != "" {
		u, err := gw.Accounts.Get(ctx, plan.Owner)
		if err != nil && !errors.Is(err, broker.ErrAccountNotFound) {
			return err
		}
		if u.Disabled || principal.AccountKind == broker.AccountKindService && u.Kind != broker.AccountKindService {
			_, err := gw.Plans.Abort(ctx, planID, map[string]any{"error": "account_unavailable"})
			return err
		}
		if principal.AccountKind == broker.AccountKindService {
			principal = u.Principal(principal.Agent)
		}
	}
	principal.SessionID = "plan/" + planID
	raw, err := json.Marshal(map[string]string{broker.PlanIDArg: planID})
	if err != nil {
		return err
	}
	call := &broker.Call{
		TraceID:   uuid.NewV7().String(),
		Timestamp: time.Now().UTC(),
		Kind:      broker.KindTool,
		Name:      broker.ExecutePlanTool,
		Principal: principal,
		RawArgs:   raw,
	}
	ctx, cancel := context.WithTimeout(ctx, planExecutionTimeout)
	defer cancel()
	if _, err := gw.Pipeline.Execute(ctx, call); err != nil {
		// A failure after the claim already left the plan Unknown (the
		// downstream may have acted). Before the claim nothing ran: a
		// transient refusal (rate limit, change window, backend down) keeps
		// the plan approved for the recovery worker; anything else
		// fails it with the agent-facing explanation.
		if broker.Outcome(nil, err) == broker.OutcomeLaunchUnknown {
			return nil // claimed and left Unknown; the gate logged the cause
		}
		e := broker.Explain(call, err)
		if e.Retryable {
			gw.logger.Warn("approved plan not executed yet; it stays approved", "plan_id", planID, "error", e.Code)
			return nil
		}
		if _, abortErr := gw.Plans.Abort(ctx, planID, map[string]any{"error": e.Code, "message": e.Message}); abortErr == nil {
			gw.logger.Info("approved plan failed before execution", "plan_id", planID, "error", e.Code)
		}
	}
	return nil
}

const approvedPlanPollInterval = 15 * time.Second

// resumeApprovedPlans recovers approved plans after a restart. The plan store's
// atomic claim also coordinates this worker with callbacks and other replicas.
func (gw *Gateway) resumeApprovedPlans(ctx context.Context) {
	ticker := time.NewTicker(approvedPlanPollInterval)
	defer ticker.Stop()
	for {
		if gw.cfg.Approval.AutoExecute {
			gw.runApprovedPlans(ctx, approval.Filter{State: approval.Approved, WithRequester: true, Limit: 200})
		} else {
			gw.runApprovedServicePlans(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (gw *Gateway) runApprovedServicePlans(ctx context.Context) {
	users, err := gw.Accounts.List(ctx)
	if err != nil {
		gw.logger.Warn("approved plan account scan failed", "error", err)
		return
	}
	for _, user := range users {
		if ctx.Err() != nil {
			return
		}
		if user.Kind != broker.AccountKindService {
			continue
		}
		gw.runApprovedPlans(ctx, approval.Filter{State: approval.Approved, Owner: user.Username, Limit: 200})
	}
}

func (gw *Gateway) runApprovedPlans(ctx context.Context, filter approval.Filter) {
	plans, err := gw.Plans.List(ctx, filter)
	if err != nil {
		gw.logger.Warn("approved plan scan failed", "subject", filter.Owner, "error", err)
		return
	}
	for _, plan := range plans {
		if ctx.Err() != nil {
			return
		}
		if gw.autoExecutes(plan) {
			if err := gw.executePlan(ctx, plan.ID); err != nil {
				gw.logger.Warn("approved plan execution failed", "plan_id", plan.ID, "error", err)
			}
		}
	}
}
