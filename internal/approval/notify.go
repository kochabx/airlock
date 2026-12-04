package approval

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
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
type Webhook struct {
	Kind   string // slack | feishu | dingtalk | wecom | webhook
	URL    string
	Client *http.Client
	// Events this channel receives; empty means DefaultEvents.
	Events []string
	// Secret signs each request: an X-Airlock-Signature header for webhook,
	// the platform's own bot signature for feishu and dingtalk. Empty sends
	// unsigned requests.
	Secret string
	// Now is the signing clock (time.Now when nil).
	Now func() time.Time
}

// Wants reports whether the channel subscribes to event.
func (w Webhook) Wants(event string) bool {
	if len(w.Events) == 0 {
		return slices.Contains(DefaultEvents, event)
	}
	return slices.Contains(w.Events, event)
}

func (w Webhook) payload(n Notice) any {
	text := n.body()
	switch w.Kind {
	case "slack":
		return map[string]any{
			"text":   text,
			"blocks": []any{map[string]any{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": text}}},
		}
	case "feishu":
		return map[string]any{"msg_type": "interactive", "card": map[string]any{
			"header": map[string]any{
				"title":    map[string]any{"tag": "plain_text", "content": n.title()},
				"template": template(n.Event),
			},
			"elements": []any{map[string]any{"tag": "div", "text": map[string]any{"tag": "lark_md", "content": text}}},
		}}
	case "dingtalk":
		return map[string]any{
			"msgtype":  "markdown",
			"markdown": map[string]any{"title": n.title(), "text": strings.ReplaceAll(text, "\n", "\n\n")},
		}
	case "wecom":
		return map[string]any{"msgtype": "markdown", "markdown": map[string]any{"content": text}}
	}
	return n
}

func template(event string) string {
	switch event {
	case EventBreakGlass, EventFailed, EventUnknown:
		return "red"
	case EventApproved, EventSucceeded:
		return "green"
	case EventRejected, EventExpired:
		return "grey"
	}
	return "orange"
}

// Signature headers of the generic webhook channel. The receiver recomputes
// v1 over "<timestamp>.<raw body>" and rejects stale timestamps.
const (
	HeaderTimestamp = "X-Airlock-Timestamp"
	HeaderSignature = "X-Airlock-Signature"
)

// SignWebhook returns the X-Airlock-Signature value for a body sent at ts
// (Unix seconds).
func SignWebhook(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d.", ts)
	mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// FeishuSign is the Feishu/Lark custom bot signature: HMAC-SHA256 keyed by
// "<timestamp>\n<secret>" over an empty message, base64-encoded.
func FeishuSign(secret string, ts int64) string {
	mac := hmac.New(sha256.New, fmt.Appendf(nil, "%d\n%s", ts, secret))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// DingTalkSign is the DingTalk custom bot signature: HMAC-SHA256 keyed by
// the secret over "<timestamp ms>\n<secret>", base64-encoded (the caller
// URL-encodes it into the query).
func DingTalkSign(secret string, tsMillis int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d\n%s", tsMillis, secret)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func (w Webhook) Notify(ctx context.Context, n Notice) error {
	now := time.Now()
	if w.Now != nil {
		now = w.Now()
	}
	payload := w.payload(n)
	target := w.URL
	if w.Secret != "" {
		switch w.Kind {
		case "feishu":
			ts := now.Unix()
			payload.(map[string]any)["timestamp"] = strconv.FormatInt(ts, 10)
			payload.(map[string]any)["sign"] = FeishuSign(w.Secret, ts)
		case "dingtalk":
			u, err := url.Parse(w.URL)
			if err != nil {
				return fmt.Errorf("dingtalk webhook URL: %w", err)
			}
			ms := now.UnixMilli()
			query := u.Query()
			query.Set("timestamp", strconv.FormatInt(ms, 10))
			query.Set("sign", DingTalkSign(w.Secret, ms))
			u.RawQuery = query.Encode()
			target = u.String()
		}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if w.Secret != "" && w.Kind == "webhook" {
		ts := now.Unix()
		req.Header.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
		req.Header.Set(HeaderSignature, SignWebhook(w.Secret, ts, raw))
	}
	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: webhookTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s notification returned HTTP %d", w.Kind, resp.StatusCode)
	}
	return nil
}

// ReviewLink is the deep link a notice carries: base with plan=<id> added to
// its query (existing parameters and the fragment are kept, an existing plan
// parameter is replaced), e.g. https://gw:9443/ui/?plan=<id>.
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
	Store
	Notifiers []Notifier
	// ReviewURL is the console (or any review page) that opens one plan;
	// notices link to ReviewLink(ReviewURL, plan ID).
	ReviewURL string
	Logger    *slog.Logger
}

// subscriber is a notifier that picks its events.
type subscriber interface{ Wants(event string) bool }

func (n Notifying) send(plan Plan, event string) {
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
	for _, notifier := range n.Notifiers {
		if s, ok := notifier.(subscriber); ok && !s.Wants(event) {
			continue
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
			defer cancel()
			if err := notifier.Notify(ctx, notice); err != nil && n.Logger != nil {
				n.Logger.Warn("approval notification failed", "plan_id", plan.ID, "error", err)
			}
		}()
	}
}

func (n Notifying) Create(ctx context.Context, plan Plan) (Plan, error) {
	created, err := n.Store.Create(ctx, plan)
	if err == nil && created.NeedsApproval {
		n.send(created, EventApprovalRequested)
	}
	return created, err
}

func (n Notifying) BreakGlass(ctx context.Context, id string, reviewer Reviewer, reason string) (Plan, error) {
	plan, err := n.Store.BreakGlass(ctx, id, reviewer, reason)
	if err == nil {
		n.send(plan, EventBreakGlass)
	}
	return plan, err
}

// Approve announces the plan once its quorum is reached.
func (n Notifying) Approve(ctx context.Context, id string, reviewer Reviewer) (Plan, error) {
	plan, err := n.Store.Approve(ctx, id, reviewer)
	if err == nil && plan.State == Approved {
		n.send(plan, EventApproved)
	}
	return plan, err
}

func (n Notifying) Reject(ctx context.Context, id string, reviewer Reviewer) error {
	err := n.Store.Reject(ctx, id, reviewer)
	if err == nil {
		n.sendCurrent(ctx, id, EventRejected)
	}
	return err
}

func (n Notifying) Complete(ctx context.Context, id string, state State, executionID string, result any) error {
	err := n.Store.Complete(ctx, id, state, executionID, result)
	if err == nil {
		n.sendCurrent(ctx, id, string(state))
	}
	return err
}

func (n Notifying) Resolve(ctx context.Context, id string, state State, executionID string) error {
	err := n.Store.Resolve(ctx, id, state, executionID)
	if err == nil {
		n.sendCurrent(ctx, id, string(state))
	}
	return err
}

func (n Notifying) Abort(ctx context.Context, id string, result any) (Plan, error) {
	plan, err := n.Store.Abort(ctx, id, result)
	if err == nil {
		n.send(plan, EventFailed)
	}
	return plan, err
}

func (n Notifying) Expire(ctx context.Context, now time.Time) ([]Plan, error) {
	plans, err := n.Store.Expire(ctx, now)
	for _, plan := range plans {
		n.send(plan, EventExpired)
	}
	return plans, err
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
type Expirer struct {
	Store    Store
	Interval time.Duration
	Logger   *slog.Logger
	Clock    Clock
}

func (e Expirer) Run(ctx context.Context) {
	if e.Interval <= 0 {
		return
	}
	ticker := time.NewTicker(e.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if plans, err := e.Store.Expire(ctx, e.Clock.Now()); err != nil {
				e.Logger.Warn("plan expiry sweep failed", "error", err)
			} else if len(plans) > 0 {
				e.Logger.Info("plans expired", "count", len(plans))
			}
		}
	}
}

// Reconciler settles plans whose execution outcome is Unknown by asking the
// connector that ran them. It never re-executes a plan.
type Reconciler struct {
	Store    Store
	Status   func(ctx context.Context, plan Plan) (State, error)
	Interval time.Duration
	Logger   *slog.Logger
}

// Once checks every Unknown plan one time.
func (r Reconciler) Once(ctx context.Context) {
	plans, err := r.Store.List(ctx, Filter{State: Unknown, Limit: 100})
	if err != nil {
		r.Logger.Warn("reconcile list failed", "error", err)
		return
	}
	for _, plan := range plans {
		state, err := r.Status(ctx, plan)
		if err != nil || (state != Succeeded && state != Failed) {
			continue
		}
		if err := r.Store.Resolve(ctx, plan.ID, state, plan.ExecutionID); err == nil {
			r.Logger.Info("plan reconciled", "plan_id", plan.ID, "state", state)
		}
	}
}

func (r Reconciler) Run(ctx context.Context) {
	if r.Interval <= 0 || r.Status == nil {
		return
	}
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.Once(ctx)
		}
	}
}
