package app

import (
	"context"
	"encoding/json/v2"
	"time"
	"uuid"

	"airlock/internal/approval"
	"airlock/internal/broker"
)

// Desk is the review desk shared by the HTTP API and the Lark card handler.
func (gw *Gateway) Desk() approval.Desk {
	desk := approval.Desk{Store: gw.Plans, TOTP: gw.TOTP}
	if gw.cfg.Approval.AutoExecute {
		desk.OnApproved = gw.ExecuteApproved
	}
	return desk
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
	plan, err := gw.Plans.Get(planID)
	if err != nil {
		return err
	}
	if plan.Requester == nil {
		_, err := gw.Plans.Abort(
			planID,
			map[string]any{
				"error":   "requester_unknown",
				"message": "the plan has no recorded requester; ask the agent to execute it",
			},
		)
		return err
	}
	principal := *plan.Requester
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
		// the plan approved so the agent can execute it later; anything else
		// fails it with the agent-facing explanation.
		e := broker.Explain(call, err)
		if e.Retryable {
			gw.logger.Warn("approved plan not executed yet; it stays approved", "plan_id", planID, "error", e.Code)
			return nil
		}
		if _, abortErr := gw.Plans.Abort(planID, map[string]any{"error": e.Code, "message": e.Message}); abortErr == nil {
			gw.logger.Info("approved plan failed before execution", "plan_id", planID, "error", e.Code)
		}
	}
	return nil
}
