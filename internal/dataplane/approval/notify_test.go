package approval

import (
	"context"
	"encoding/json/v2"
	"errors"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"

	"github.com/kochabx/airlock/internal/storage/memstore"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Reference vectors computed independently (Python hmac) from the
// platforms' published algorithms.
const signSecret = "SEC-test-secret"

func TestSignatureVectors(t *testing.T) {
	if got := FeishuSign(signSecret, 1764633600); got != "s+lm+7K9VWq6XoZfYP95dF23ppLwQfzMzmp109JF7Og=" {
		t.Errorf("feishu sign = %s", got)
	}
	if got := DingTalkSign(signSecret, 1764633600123); got != "Cj9VJPBTwGfkNIT4lKESSKYr5+pbGkM58+O2XtfAo1Y=" {
		t.Errorf("dingtalk sign = %s", got)
	}
	if got := SignWebhook(signSecret, 1764633600, []byte(`{"a":1}`)); got != "v1=6823457177c8d5a939bde3a5953ce228d750e3255ae90ddf0ebbfa0cf2e83da3" {
		t.Errorf("webhook sign = %s", got)
	}
	// The timestamp is part of every signature.
	if FeishuSign(signSecret, 1) == FeishuSign(signSecret, 2) || DingTalkSign(signSecret, 1) == DingTalkSign(signSecret, 2) ||
		SignWebhook(signSecret, 1, nil) == SignWebhook(signSecret, 2, nil) {
		t.Fatal("timestamp does not change the signature")
	}
}

type captured struct {
	header http.Header
	query  url.Values
	body   map[string]any
	raw    []byte
}

func capture(t *testing.T) (*httptest.Server, chan captured) {
	t.Helper()
	got := make(chan captured, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		got <- captured{header: r.Header.Clone(), query: r.URL.Query(), body: body, raw: raw}
	}))
	t.Cleanup(server.Close)
	return server, got
}

func TestSignedNotifications(t *testing.T) {
	now := time.Unix(1764633600, 123_000_000)
	clock := func() time.Time { return now }
	notice := Notice{Event: EventApprovalRequested, PlanID: "p1", Tool: "k8s.scale", Expires: now.Add(time.Minute)}

	t.Run("webhook", func(t *testing.T) {
		server, got := capture(t)
		if err := (Webhook{Kind: "webhook", URL: server.URL, Secret: signSecret, Now: clock, Client: server.Client()}).Notify(t.Context(), notice); err != nil {
			t.Fatal(err)
		}
		c := <-got
		ts := c.header.Get(HeaderTimestamp)
		if ts != "1764633600" || c.header.Get(HeaderSignature) != SignWebhook(signSecret, 1764633600, c.raw) {
			t.Fatalf("headers %v", c.header)
		}
	})
	t.Run("feishu", func(t *testing.T) {
		server, got := capture(t)
		if err := (Webhook{Kind: "feishu", URL: server.URL, Secret: signSecret, Now: clock, Client: server.Client()}).Notify(t.Context(), notice); err != nil {
			t.Fatal(err)
		}
		c := <-got
		if c.body["timestamp"] != "1764633600" || c.body["sign"] != FeishuSign(signSecret, 1764633600) || c.body["msg_type"] != "interactive" {
			t.Fatalf("body %v", c.body)
		}
	})
	t.Run("dingtalk", func(t *testing.T) {
		server, got := capture(t)
		if err := (Webhook{Kind: "dingtalk", URL: server.URL + "/robot/send?access_token=abc", Secret: signSecret, Now: clock, Client: server.Client()}).Notify(t.Context(), notice); err != nil {
			t.Fatal(err)
		}
		c := <-got
		ms := strconv.FormatInt(now.UnixMilli(), 10)
		if c.query.Get("access_token") != "abc" || c.query.Get("timestamp") != ms || c.query.Get("sign") != DingTalkSign(signSecret, now.UnixMilli()) {
			t.Fatalf("query %v", c.query)
		}
	})
	t.Run("unsigned unchanged", func(t *testing.T) {
		for _, kind := range []string{"webhook", "feishu", "dingtalk"} {
			server, got := capture(t)
			if err := (Webhook{Kind: kind, URL: server.URL + "?access_token=abc", Now: clock, Client: server.Client()}).Notify(t.Context(), notice); err != nil {
				t.Fatal(err)
			}
			c := <-got
			if c.header.Get(HeaderSignature) != "" || c.header.Get(HeaderTimestamp) != "" || c.body["sign"] != nil || c.query.Has("sign") || c.query.Has("timestamp") {
				t.Fatalf("%s: unsigned request carries a signature: %v %v %v", kind, c.header, c.body, c.query)
			}
		}
	})
}

func TestNotificationsAndReconciler(t *testing.T) {
	received := make(chan map[string]any, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.UnmarshalRead(r.Body, &body)
		received <- body
	}))
	defer server.Close()
	store := Notifying{Store: memstore.NewPlanStore(), Notifiers: []Notifier{Webhook{Kind: "feishu", URL: server.URL, Client: server.Client()}}, ReviewURL: "https://gate.example/approvals"}
	plan, err := store.Create(t.Context(), plans.Plan{Owner: "agent", Tool: "k8s.scale", NeedsApproval: true, Hash: "h", Expires: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case body := <-received:
		if body["msg_type"] != "interactive" {
			t.Fatalf("unexpected feishu payload %v", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no approval notification")
	}
	if _, err := store.BreakGlass(t.Context(), plan.ID, plans.Reviewer{Subject: "oncall", SystemRoles: []string{iam.RoleBreakGlass}}, "outage"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("no break-glass notification")
	}
	if _, err := store.Claim(t.Context(), plan.ID, "agent", "h"); err != nil {
		t.Fatal(err)
	}
	_ = store.Complete(t.Context(), plan.ID, plans.Unknown, "job-9", nil)
	r := Reconciler{Store: store, Status: func(_ context.Context, p plans.Plan) (plans.State, error) {
		if p.ExecutionID != "job-9" {
			return "", errors.New("unexpected")
		}
		return plans.Failed, nil
	}, Logger: discard()}
	r.Once(t.Context())
	if got, _ := store.Get(t.Context(), plan.ID); got.State != plans.Failed {
		t.Fatalf("reconciler did not settle plan: %s", got.State)
	}
}

type notifyRoundTripper func(*http.Request) (*http.Response, error)

func (f notifyRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestTelegramDoesNotExposeBotTokenInTransportError(t *testing.T) {
	const token = "test-telegram-token"
	client := &http.Client{Transport: notifyRoundTripper(func(r *http.Request) (*http.Response, error) {
		return nil, &url.Error{Op: "dial", URL: r.URL.String(), Err: context.DeadlineExceeded}
	})}
	w := Webhook{Kind: "telegram", Secret: token, Client: client}
	if err := w.Notify(t.Context(), Notice{}); err == nil || strings.Contains(err.Error(), token) {
		t.Fatal("Telegram transport failure was missing or disclosed a token")
	}
}
