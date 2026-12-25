package approval

import (
	"context"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"fmt"
	"github.com/gorilla/websocket"
	"github.com/kochabx/airlock/internal/broker/netguard"
	"github.com/kochabx/airlock/internal/broker/plans"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"
	lark "github.com/larksuite/oapi-sdk-go/v3"
	larkcore "github.com/larksuite/oapi-sdk-go/v3/core"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher/callback"
	larkim "github.com/larksuite/oapi-sdk-go/v3/service/im/v1"
	larkws "github.com/larksuite/oapi-sdk-go/v3/ws"
)

// LarkBaseURL maps the configured domain to the Open Platform base URL:
// feishu (China), lark (international) or a custom https URL (private
// deployment).
func LarkBaseURL(domain string) (string, error) {
	switch domain {
	case "", "feishu":
		return lark.FeishuBaseUrl, nil
	case "lark":
		return lark.LarkBaseUrl, nil
	}
	u, err := url.Parse(domain)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" {
		return "", fmt.Errorf("lark domain must be feishu, lark or an https base URL")
	}
	return strings.TrimRight(domain, "/"), nil
}

// LarkAPI sends and updates interactive cards.
type LarkAPI interface {
	Send(ctx context.Context, receiveIDType, receiveID, idempotencyKey, card string) (messageID string, err error)
	Patch(ctx context.Context, messageID, card string) error
}

// LarkApp is the self-built app's identity.
type LarkApp struct {
	BaseURL, AppID, AppSecret string
}

func larkHTTPClient() *http.Client {
	client := netguard.NewHTTPClient(netguard.TransportOptions{})
	client.Timeout = webhookTimeout
	return client
}

// NewLarkAPI talks to the Open Platform with the app's tenant token.
func NewLarkAPI(app LarkApp) LarkAPI {
	return larkSDK{
		client: lark.NewClient(
			app.AppID,
			app.AppSecret,
			lark.WithOpenBaseUrl(app.BaseURL),
			lark.WithLogLevel(larkcore.LogLevelError),
			lark.WithReqTimeout(webhookTimeout),
			lark.WithHttpClient(larkHTTPClient()),
		),
	}
}

type larkSDK struct{ client *lark.Client }

func (l larkSDK) Send(ctx context.Context, receiveIDType, receiveID, key, card string) (string, error) {
	req := larkim.NewCreateMessageReqBuilder().ReceiveIdType(receiveIDType).
		Body(larkim.NewCreateMessageReqBodyBuilder().ReceiveId(receiveID).MsgType("interactive").Content(card).Uuid(key).Build()).
		Build()
	resp, err := l.client.Im.V1.Message.Create(ctx, req)
	if err != nil {
		return "", err
	}
	if !resp.Success() || resp.Data == nil || resp.Data.MessageId == nil {
		return "", fmt.Errorf("lark send card: code %d", resp.Code)
	}
	return *resp.Data.MessageId, nil
}

func (l larkSDK) Patch(ctx context.Context, messageID, card string) error {
	req := larkim.NewPatchMessageReqBuilder().
		MessageId(messageID).
		Body(larkim.NewPatchMessageReqBodyBuilder().Content(card).Build()).
		Build()
	resp, err := l.client.Im.V1.Message.Patch(ctx, req)
	if err != nil {
		return err
	}
	if !resp.Success() {
		return fmt.Errorf("lark update card: code %d", resp.Code)
	}
	return nil
}

// Lark posts approval cards (Card JSON 2.0) to a chat or user, takes
// approve/reject clicks over the app's WebSocket connection, and updates the
// card in place as the plan moves on. Cards show what a reviewer needs to
// decide; tool arguments never appear on them.
type Lark struct {
	API                      LarkAPI
	ReceiveIDType, ReceiveID string
	Store                    plans.Store
	Desk                     Desk
	Clock                    plans.Clock
	// Lookup resolves a Lark open_id to an account reviewer.
	Lookup func(ctx context.Context, openID string) (plans.Reviewer, bool)
	Audit  broker.AuditSink
	Logger *slog.Logger
	// Attempts counts approve clicks per reviewer across replicas (Redis
	// in HA mode); nil keeps the count in this process.
	Attempts broker.Counter

	attemptsMu sync.Mutex
	attempts   map[string]larkAttempts
}

// larkTOTPAttempts approve clicks per reviewer per larkTOTPWindow bound
// guessing the 6-digit code through the card.
const (
	larkTOTPAttempts = 5
	larkTOTPWindow   = 5 * time.Minute
)

var errLarkAttemptLimit = errors.New("Lark approval attempt limit exceeded")

type larkAttempts struct {
	n     int
	reset time.Time
}

// allowAttempt counts one approve click for subject and reports whether it
// is within budget. A shared counter that fails refuses (fail closed).
func (l *Lark) allowAttempt(ctx context.Context, subject string) bool {
	if l.Attempts != nil {
		n, err := broker.IncrWindow(ctx, l.Attempts, "lark:totp:"+subject, larkTOTPWindow)
		return err == nil && n <= larkTOTPAttempts
	}
	now := l.Clock.Now()
	l.attemptsMu.Lock()
	defer l.attemptsMu.Unlock()
	if l.attempts == nil {
		l.attempts = map[string]larkAttempts{}
	}
	if len(l.attempts) > 1024 {
		for k, a := range l.attempts {
			if now.After(a.reset) {
				delete(l.attempts, k)
			}
		}
		if len(l.attempts) >= 4096 {
			if _, exists := l.attempts[subject]; !exists {
				return false
			}
		}
	}
	a := l.attempts[subject]
	if now.After(a.reset) {
		a = larkAttempts{}
	}
	if a.reset.IsZero() {
		a.reset = now.Add(larkTOTPWindow)
	}
	a.n++
	l.attempts[subject] = a
	return a.n <= larkTOTPAttempts
}

// Notify sends the approval card for a new plan and updates it on every
// later event. The card shows the plan's current state, so notifications
// that arrive out of order still leave the latest state on the card.
func (l *Lark) Notify(ctx context.Context, n Notice) error {
	plan, current := l.current(ctx, n)
	if n.Event == EventApprovalRequested && plan.LarkMessageID == "" {
		card, err := json.Marshal(LarkCard(plan))
		if err != nil {
			return err
		}
		id, err := l.API.Send(ctx, l.ReceiveIDType, l.ReceiveID, plan.ID, string(card))
		if err != nil {
			return err
		}
		return l.Store.SetLarkMessage(ctx, plan.ID, id)
	}
	if plan.LarkMessageID == "" {
		if n.Event != EventBreakGlass {
			return nil // no card to update
		}
		// Break-glass without a card (created before Lark was set up): post one.
		card, err := json.Marshal(LarkCard(plan))
		if err != nil {
			return err
		}
		_, err = l.API.Send(ctx, l.ReceiveIDType, l.ReceiveID, plan.ID+"-bg", string(card))
		return err
	}
	if !current && n.Event == EventExpired {
		plan.State = plans.Expired
	}
	card, err := json.Marshal(LarkCard(plan))
	if err != nil {
		return err
	}
	return l.API.Patch(ctx, plan.LarkMessageID, string(card))
}

// current re-reads the plan; an expired plan is no longer readable, so the
// notice stands in for it.
func (l *Lark) current(ctx context.Context, n Notice) (plans.Plan, bool) {
	if plan, err := l.Store.Get(ctx, n.PlanID); err == nil {
		return plan, true
	}
	return plans.Plan{
		ID:            n.PlanID,
		State:         plans.State(n.State),
		Tool:          n.Tool,
		Impact:        n.Impact,
		Owner:         n.Owner,
		Quorum:        n.Quorum,
		Expires:       n.Expires,
		BreakGlass:    n.Event == EventBreakGlass,
		LarkMessageID: n.LarkMessageID,
	}, false
}

// Card colors by state.
func larkTemplate(state plans.State) string {
	switch state {
	case plans.Approved, plans.Executing:
		return "blue"
	case plans.Succeeded:
		return "green"
	case plans.Failed, plans.Unknown:
		return "red"
	case plans.Rejected, plans.Expired:
		return "grey"
	case plans.Planned:
		return "orange"
	default:
		return "orange"
	}
}

var larkStateText = map[plans.State]string{
	plans.Planned: "待审批", plans.Approved: "已批准", plans.Executing: "执行中", plans.Succeeded: "执行成功",
	plans.Failed: "执行失败", plans.Unknown: "执行结果未知，请先核实实际结果再重试",
	plans.Rejected: "已拒绝", plans.Expired: "已过期",
}

func plainText(s string) map[string]any { return map[string]any{"tag": "plain_text", "content": s} }

// LarkCard renders a plan as a Card JSON 2.0 card. Only a planned plan gets
// the review form: a TOTP input and an approve button that submit together,
// and a reject button outside the form.
func LarkCard(p plans.Plan) map[string]any {
	title := "审批申请：" + p.Tool
	if p.BreakGlass {
		title = "紧急放行：" + p.Tool + "（需要合规复核）"
	}
	lines := []string{
		"**计划 ID**：" + p.ID,
		"**工具**：" + larkEscape(p.Tool),
		"**影响**：" + larkEscape(p.Impact),
		"**申请人**：" + larkEscape(p.Owner),
		fmt.Sprintf("**审批进度**：%d/%d", len(p.Approvals), max(1, p.Quorum)),
		"**过期时间**：" + p.Expires.UTC().Format(time.RFC3339),
		"**状态**：" + larkStateText[p.State],
	}
	// Failed includes plans aborted before execution; their result is the reason.
	if p.State.Claimed() {
		if summary := Summary(p.Result); summary != "" {
			lines = append(lines, "**结果**："+larkEscape(summary))
		}
	}
	elements := []any{map[string]any{"tag": "markdown", "content": strings.Join(lines, "\n")}}
	if p.State == plans.Planned {
		value := func(action string) map[string]any { return map[string]any{"action": action, "planId": p.ID} }
		elements = append(elements,
			map[string]any{"tag": "form", "name": "review", "elements": []any{
				map[string]any{"tag": "input", "name": "totpCode", "max_length": 6, "width": "fill",
					"label": plainText("动态验证码（TOTP）"), "placeholder": plainText("请输入身份验证器中的 6 位动态验证码")},
				map[string]any{"tag": "button", "name": plans.ActionApprove, "type": "primary", "text": plainText("批准"),
					"form_action_type": "submit", "behaviors": []any{map[string]any{"type": "callback", "value": value(plans.ActionApprove)}}},
			}},
			map[string]any{"tag": "button", "name": plans.ActionReject, "type": "danger", "text": plainText("拒绝"),
				"behaviors": []any{map[string]any{"type": "callback", "value": value(plans.ActionReject)}}},
		)
	}
	return map[string]any{
		"schema": "2.0",
		"config": map[string]any{"update_multi": true},
		"header": map[string]any{"title": plainText(title), "template": larkTemplate(p.State)},
		"body":   map[string]any{"elements": elements},
	}
}

// larkEscape keeps result text from turning into card markup or mentions.
func larkEscape(s string) string {
	return strings.NewReplacer("<", "&lt;", ">", "&gt;", "*", "\\*", "_", "\\_", "`", "'", "\n", " ").Replace(s)
}

// HandleCardAction handles a click on an approval card. The clicking user
// must be a registered reviewer; approving needs their TOTP code from the
// card form when TOTP applies. The response replaces the card with its new
// state, so the form disappears once the plan is decided.
func (l *Lark) HandleCardAction(
	ctx context.Context,
	event *callback.CardActionTriggerEvent,
) (*callback.CardActionTriggerResponse, error) {
	toast := func(kind, text string) *callback.CardActionTriggerResponse {
		return &callback.CardActionTriggerResponse{Toast: &callback.Toast{Type: kind, Content: text}}
	}
	if event == nil || event.Event == nil || event.Event.Action == nil || event.Event.Operator == nil {
		return toast("error", "审批操作格式有误。"), nil
	}
	action, _ := event.Event.Action.Value["action"].(string)
	planID, _ := event.Event.Action.Value["planId"].(string)
	if _, err := uuid.Parse(planID); err != nil || (action != plans.ActionApprove && action != plans.ActionReject) {
		return toast("error", "无法识别此审批操作。"), nil //nolint:nilerr // user-facing toast on invalid card action
	}
	if l.Lookup == nil {
		return toast("error", "暂时无法查询审批人，请稍后重试。"), nil
	}
	reviewer, ok := l.Lookup(ctx, event.Event.Operator.OpenID)
	if !ok {
		l.audit(ctx, "unknown", action, planID, broker.DecisionDeny, "reviewer_unregistered")
		return toast("error", "你的账号尚未登记为审批人。"), nil
	}
	principal := broker.Principal{Subject: reviewer.Subject, SystemRoles: reviewer.SystemRoles, AllowedScopes: reviewer.AllowedScopes}
	decision := broker.DecisionAllow
	if action == plans.ActionReject {
		decision = broker.DecisionDeny
	}
	if !l.audit(ctx, reviewer.Subject, action, planID, decision, broker.OutcomeReviewIntent) {
		return toast("error", "审计记录暂不可用，本次审批未提交。"), nil
	}
	var err error
	if action == plans.ActionApprove {
		code, _ := event.Event.Action.FormValue["totpCode"].(string)
		err = l.Desk.approve(ctx, planID, principal, code, func() error {
			if !l.allowAttempt(ctx, reviewer.Subject) {
				return errLarkAttemptLimit
			}
			return nil
		})
	} else {
		err = l.Desk.Reject(ctx, planID, principal)
	}
	switch {
	case errors.Is(err, errLarkAttemptLimit):
		l.audit(ctx, reviewer.Subject, action, planID, broker.DecisionDeny, "totp_rate_limited")
		return toast("error", "审批尝试次数过多，请等待几分钟后重试。"), nil
	case errors.Is(err, broker.ErrTOTPInvalid):
		l.audit(ctx, reviewer.Subject, action, planID, broker.DecisionDeny, "totp_rejected")
		return toast("error", "动态验证码未填写、错误或已使用，请输入新的验证码。"), nil
	case errors.Is(err, broker.ErrReviewDenied):
		return toast("error", "你没有权限审批此计划。请确认该计划由他人发起，且你的账号拥有审批角色。"), nil
	case errors.Is(err, broker.ErrPlanNotFound):
		return toast("error", "该计划已过期或不存在。"), nil
	case err != nil:
		return toast("warning", "该计划已处理。"), nil //nolint:nilerr // user-facing toast on plan conflict
	}
	response := toast("success", map[string]string{plans.ActionApprove: "已记录你的批准。", plans.ActionReject: "计划已拒绝。"}[action])
	if plan, err := l.Store.Get(ctx, planID); err == nil {
		response.Card = &callback.Card{Type: "raw", Data: LarkCard(plan)}
	}
	return response, nil
}

func (l *Lark) audit(ctx context.Context, subject, action, planID string, decision broker.DecisionKind, result string) bool {
	if l.Audit == nil {
		return true
	}
	event := broker.AuditEvent{
		Time:      l.Clock.Now().UTC(),
		TraceID:   uuid.NewV7().String(),
		Principal: subject,
		Agent:     "reviewer:lark",
		Tool:      action + "_plan",
		PlanID:    planID,
		Decision:  decision,
		Result:    result,
	}
	if err := l.Audit.Write(ctx, event); err != nil {
		if l.Logger != nil {
			l.Logger.Error("lark review audit failed", "plan_id", planID, "error", err)
		}
		return false
	}
	return true
}

// Listen keeps the app's WebSocket connection to the Open Platform and
// dispatches card clicks until ctx ends. No inbound port is opened.
func (l *Lark) Listen(ctx context.Context, app LarkApp) error {
	handler := dispatcher.NewEventDispatcher("", "").OnP2CardActionTrigger(l.HandleCardAction)
	client := larkws.NewClient(
		app.AppID,
		app.AppSecret,
		larkws.WithEventHandler(handler),
		larkws.WithDomain(app.BaseURL),
		larkws.WithHttpClient(larkHTTPClient()),
		larkws.WithWebSocketDialer(&websocket.Dialer{
			NetDialContext:   netguard.GuardedDialContext(true),
			HandshakeTimeout: webhookTimeout,
			TLSClientConfig:  &tls.Config{MinVersion: tls.VersionTLS12},
		}),
		larkws.WithLogLevel(larkcore.LogLevelError),
	)
	return client.Start(ctx)
}
