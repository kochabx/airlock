package approval

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker/plans"
)

const (
	// webhookTimeout bounds one webhook or Lark API request; notifyTimeout
	// one notifier's delivery of one event, which runs in the background.
	webhookTimeout = 10 * time.Second
	notifyTimeout  = 15 * time.Second
)

// Plan lifecycle events a notifier can subscribe to.
const (
	EventApprovalRequested = "approval_requested"
	EventBreakGlass        = "break_glass"
	EventApproved          = "approved"
	EventRejected          = "rejected"
	EventExpired           = "expired"
	EventSucceeded         = "succeeded"
	EventFailed            = "failed"
	EventUnknown           = "unknown"
)

// Events lists every event, in lifecycle order.
var Events = []string{
	EventApprovalRequested,
	EventBreakGlass,
	EventApproved,
	EventRejected,
	EventExpired,
	EventSucceeded,
	EventFailed,
	EventUnknown,
}

// DefaultEvents are sent to a channel that does not choose: the ones a
// reviewer must act on.
var DefaultEvents = []string{EventApprovalRequested, EventBreakGlass}

// Notice describes a plan event. It never carries tool arguments or
// results, only what a reviewer needs to open the plan.
type Notice struct {
	Event     string    `json:"event"`
	State     string    `json:"state"`
	PlanID    string    `json:"plan_id"`
	Tool      string    `json:"tool"`
	Impact    string    `json:"impact"`
	Owner     string    `json:"owner"`
	Quorum    int       `json:"quorum"`
	Reason    string    `json:"reason,omitempty"`
	Expires   time.Time `json:"expires"`
	ReviewURL string    `json:"review_url,omitempty"`
	// LarkMessageID is the plan's approval card (for the Lark channel only).
	LarkMessageID string `json:"-"`
}

func (n Notice) title() string {
	switch n.Event {
	case EventBreakGlass:
		return "[airlock] BREAK-GLASS executed approval for " + n.Tool + " — compliance review required"
	case EventApproved:
		return "[airlock] Plan approved for " + n.Tool
	case EventRejected:
		return "[airlock] Plan rejected for " + n.Tool
	case EventExpired:
		return "[airlock] Plan expired without execution for " + n.Tool
	case EventSucceeded:
		return "[airlock] Plan executed successfully for " + n.Tool
	case EventFailed:
		return "[airlock] Plan execution failed for " + n.Tool
	case EventUnknown:
		return "[airlock] Plan outcome UNKNOWN for " + n.Tool + " — reconcile before retrying"
	}
	return "[airlock] Approval requested for " + n.Tool
}

func (n Notice) body() string {
	lines := []string{
		n.title(),
		"Plan: " + n.PlanID,
		"Impact: " + n.Impact,
		"Requested by: " + n.Owner,
		fmt.Sprintf("Approvals needed: %d", max(1, n.Quorum)),
		"Expires: " + n.Expires.UTC().Format(time.RFC3339),
	}
	if n.Reason != "" {
		lines = append(lines, "Reason: "+n.Reason)
	}
	if n.ReviewURL != "" {
		lines = append(lines, "Review: "+n.ReviewURL)
	}
	return strings.Join(lines, "\n")
}

type Notifier interface {
	Notify(ctx context.Context, n Notice) error
}

// Webhook posts a notice in the payload format of a chat platform.
func ReviewLink(base, planID string) string {
	u, err := url.Parse(base)
	if err != nil || base == "" {
		return ""
	}
	q := u.Query()
	q.Set("plan", planID)
	u.RawQuery = q.Encode()
	return u.String()
}

// Notifying wraps a store and announces every plan state change to the
// channels that subscribe to it. Notifications are sent after the change is
// stored and never block or undo it.
type Notifying struct {
	plans.Store
	Notifiers     []Notifier
	NotifiersFunc func() []Notifier
	// ReviewURL is the console (or any review page) that opens one plan;
	// notices link to ReviewLink(ReviewURL, plan ID).
	ReviewURL string
	Logger    *slog.Logger
	// Queue delivers notices (nil: a shared default queue). The gateway
	// closes its own queue on shutdown so pending notices are sent.
	Queue *Queue
}

// subscriber is a notifier that picks its events.
type subscriber interface{ Wants(event string) bool }

func (n Notifying) send(plan plans.Plan, event string) {
	notice := Notice{
		Event:         event,
		State:         string(plan.State),
		PlanID:        plan.ID,
		Tool:          plan.Tool,
		Impact:        plan.Impact,
		Owner:         plan.Owner,
		Quorum:        plan.Quorum,
		Reason:        plan.BreakGlassReason,
		Expires:       plan.Expires,
		LarkMessageID: plan.LarkMessageID,
	}
	if n.ReviewURL != "" {
		notice.ReviewURL = ReviewLink(n.ReviewURL, plan.ID)
	}
	queue := n.Queue
	if queue == nil {
		queue = defaultQueue()
	}
	notifiers := n.Notifiers
	if n.NotifiersFunc != nil {
		notifiers = n.NotifiersFunc()
	}
	for _, notifier := range notifiers {
		if s, ok := notifier.(subscriber); ok && !s.Wants(event) {
			continue
		}
		target := fmt.Sprintf("%T", notifier)
		switch current := notifier.(type) {
		case Webhook:
			target = current.Kind + "\x00" + current.URL + "\x00" + current.ChatID
		case *Lark:
			target = "lark-app\x00" + current.ReceiveIDType + "\x00" + current.ReceiveID
		}
		key := sha256.Sum256([]byte(target))
		accepted := queue.Submit(plan.ID+"\x00"+hex.EncodeToString(key[:]), func(base context.Context) {
			ctx, cancel := context.WithTimeout(base, notifyTimeout)
			defer cancel()
			if err := notifier.Notify(ctx, notice); err != nil && n.Logger != nil {
				n.Logger.Warn("approval notification failed", "plan_id", plan.ID, "error", err)
			}
		})
		if !accepted && n.Logger != nil {
			n.Logger.Warn("approval notification dropped: queue full", "plan_id", plan.ID, "event", event)
		}
	}
}

func (n Notifying) Create(ctx context.Context, plan plans.Plan) (plans.Plan, error) {
	created, err := n.Store.Create(ctx, plan)
	if err == nil && created.NeedsApproval {
		n.send(created, EventApprovalRequested)
	}
	return created, err
}

func (n Notifying) BreakGlass(ctx context.Context, id string, reviewer plans.Reviewer, reason string) (plans.Plan, error) {
	plan, err := n.Store.BreakGlass(ctx, id, reviewer, reason)
	if err == nil {
		n.send(plan, EventBreakGlass)
	}
	return plan, err
}

// Approve announces the plan once its quorum is reached.
func (n Notifying) Approve(ctx context.Context, id string, reviewer plans.Reviewer) (plans.Plan, error) {
	plan, err := n.Store.Approve(ctx, id, reviewer)
	if err == nil && plan.State == plans.Approved {
		n.send(plan, EventApproved)
	}
	return plan, err
}

func (n Notifying) Reject(ctx context.Context, id string, reviewer plans.Reviewer) error {
	err := n.Store.Reject(ctx, id, reviewer)
	if err == nil {
		n.sendCurrent(ctx, id, EventRejected)
	}
	return err
}

func (n Notifying) Complete(ctx context.Context, id string, state plans.State, executionID string, result any) error {
	err := n.Store.Complete(ctx, id, state, executionID, result)
	if err == nil {
		n.sendCurrent(ctx, id, string(state))
	}
	return err
}

func (n Notifying) Resolve(ctx context.Context, id string, state plans.State, executionID string) error {
	err := n.Store.Resolve(ctx, id, state, executionID)
	if err == nil {
		n.sendCurrent(ctx, id, string(state))
	}
	return err
}

func (n Notifying) Abort(ctx context.Context, id string, result any) (plans.Plan, error) {
	plan, err := n.Store.Abort(ctx, id, result)
	if err == nil {
		n.send(plan, EventFailed)
	}
	return plan, err
}

func (n Notifying) Expire(ctx context.Context, now time.Time) ([]plans.Plan, error) {
	moved, err := n.Store.Expire(ctx, now)
	for _, plan := range moved {
		n.send(plan, EventExpired)
	}
	return moved, err
}

// sendCurrent announces a change whose store method returns no plan.
func (n Notifying) sendCurrent(ctx context.Context, id, event string) {
	plan, err := n.Store.Get(ctx, id)
	if err != nil {
		if n.Logger != nil {
			n.Logger.Warn("plan notification skipped: plan unreadable", "plan_id", id, "event", event)
		}
		return
	}
	n.send(plan, event)
}

// Expirer moves plans past their expiry to Expired on a timer, so channels
// hear about expiry even when nobody asks for the plan again.
