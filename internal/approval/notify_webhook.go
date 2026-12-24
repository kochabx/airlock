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
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker/netguard"
	"github.com/kochabx/airlock/internal/broker/protocol"
)

// Webhook posts a notice in the payload format of a chat platform.
type Webhook struct {
	Kind   string // slack | lark | feishu | telegram | dingtalk | wecom | webhook
	URL    string
	ChatID string
	// Events this channel receives; empty means DefaultEvents.
	Events []string
	// Secret signs each request (X-Airlock-Signature for webhook, bot signature
	// for lark/feishu/dingtalk) or holds the Bot Token for telegram.
	Secret string
	Client *http.Client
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
	case "feishu", "lark":
		return map[string]any{"msg_type": "interactive", "card": map[string]any{
			"header": map[string]any{
				"title":    map[string]any{"tag": "plain_text", "content": n.title()},
				"template": template(n.Event),
			},
			"elements": []any{map[string]any{"tag": "div", "text": map[string]any{"tag": "lark_md", "content": text}}},
		}}
	case "telegram":
		return map[string]any{
			"chat_id":                  w.ChatID,
			"text":                     n.title() + "\n\n" + text,
			"disable_web_page_preview": true,
		}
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
	HeaderTimestamp = protocol.HeaderTimestamp
	HeaderSignature = protocol.HeaderSignature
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
	if w.Kind == "telegram" {
		base := strings.TrimRight(w.URL, "/")
		if base == "" {
			base = "https://api.telegram.org"
		}
		target = base + "/bot" + w.Secret + "/sendMessage"
	} else if w.Secret != "" {
		switch w.Kind {
		case "feishu", "lark":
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
		if w.Kind == "telegram" {
			return fmt.Errorf("invalid Telegram notification URL")
		}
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
		client = webhookClient
	}
	resp, err := client.Do(req)
	if err != nil {
		if w.Kind == "telegram" {
			if ctx.Err() != nil {
				return fmt.Errorf("telegram notification request: %w", ctx.Err())
			}
			return fmt.Errorf("telegram notification request failed")
		}
		return err
	}
	// Drain so the connection is reused; a webhook answer is small.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		if msg := strings.TrimSpace(string(body)); msg != "" && w.Kind != "telegram" {
			return fmt.Errorf("%s notification returned HTTP %d: %s", w.Kind, resp.StatusCode, msg)
		}
		return fmt.Errorf("%s notification returned HTTP %d", w.Kind, resp.StatusCode)
	}
	if len(body) > 0 {
		switch w.Kind {
		case "lark", "feishu":
			var res struct {
				Code          int    `json:"code"`
				Msg           string `json:"msg"`
				StatusCode    int    `json:"StatusCode"`
				StatusMessage string `json:"StatusMessage"`
			}
			if err := json.Unmarshal(body, &res); err == nil {
				if res.Code != 0 {
					return fmt.Errorf("lark notification failed (code=%d): %s", res.Code, res.Msg)
				}
				if res.StatusCode != 0 {
					return fmt.Errorf("lark notification failed (status=%d): %s", res.StatusCode, res.StatusMessage)
				}
			}
		case "telegram":
			var res struct {
				OK *bool `json:"ok"`
			}
			if err := json.Unmarshal(body, &res); err == nil && res.OK != nil && !*res.OK {
				return fmt.Errorf("telegram notification was rejected")
			}
		}
	}
	return nil
}

// webhookClient is shared so connections are reused; it never follows a
// redirect, which could carry a signed notice to another host.
var webhookClient = netguard.NewClient(netguard.ClientOptions{
	Timeout: webhookTimeout,
})
