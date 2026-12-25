package admin_test

import (
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/ingress/console"

	"github.com/kochabx/airlock/internal/storage/memstore"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

// TestWebhookToWebApproval is the vendor-neutral loop without approval.lark:
// a plain webhook carries the deep link, the console opens it on the
// management plane, and the reviewer approves there.
func TestWebhookToWebApproval(t *testing.T) {
	notices := make(chan map[string]any, 4)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.UnmarshalRead(r.Body, &body)
		notices <- body
	}))
	defer hook.Close()
	store := approval.Notifying{
		Store:     memstore.NewPlanStore(),
		Notifiers: []approval.Notifier{approval.Webhook{Kind: "webhook", URL: hook.URL, Client: hook.Client(), Events: []string{approval.EventApprovalRequested, approval.EventApproved}}},
		ReviewURL: "https://gw.example:9443/ui/",
	}
	plan, err := store.Create(t.Context(), plans.Plan{Owner: "agent", Tool: "k8s.scale", Impact: "orders/web replicas 3→5", DryRun: "replicas: 3 -> 5", NeedsApproval: true, Hash: "h", Expires: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	next := func() map[string]any {
		select {
		case n := <-notices:
			return n
		case <-time.After(5 * time.Second):
			t.Fatal("no webhook notice")
			return nil
		}
	}
	notice := next()
	link, err := url.Parse(notice["review_url"].(string))
	if err != nil || link.Host != "gw.example:9443" || link.Path != "/ui/" || link.Query().Get("plan") != plan.ID {
		t.Fatalf("review link %v: %v", notice["review_url"], err)
	}

	h := HTTP{
		Agent:     Tokens{"agent-token": {Subject: "agent"}},
		Reviewer:  Tokens{"alice": {Subject: "alice", Roles: []string{"sre"}, SystemRoles: []string{iam.RoleApprover}}},
		AdminAuth: Tokens{"admin-token": {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}},
		Admin:     fakeAdmin{}, Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Plans: approval.Desk{Store: store, TOTP: approval.InsecureAcceptAnyTOTP()}, Audit: &audit.JSONL{Writer: io.Discard},
		Limits: RateLimits{Review: 1000, Admin: 1000}, UI: true, AdminListen: "127.0.0.1:9443",
	}
	management := h.ManagementHandler()
	if console.Assets() != nil {
		if page := send(management, "", "GET", link.RequestURI(), ""); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `id="root"`) {
			t.Fatalf("console deep link: %d", page.Code)
		}
	}
	if w := send(management, "", "GET", "/ui?plan="+plan.ID, ""); w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/ui/?plan="+plan.ID {
		t.Fatalf("redirect dropped the plan: %d %q", w.Code, w.Header().Get("Location"))
	}
	view := send(management, "alice", "GET", "/approvals/"+plan.ID, "")
	var shown broker.PlanView
	if view.Code != http.StatusOK || json.Unmarshal(view.Body.Bytes(), &shown) != nil || shown.DryRun != "replicas: 3 -> 5" || shown.Impact == "" {
		t.Fatalf("plan view: %d %s", view.Code, view.Body)
	}
	if w := send(management, "alice", "POST", "/approvals/"+plan.ID, `{"reason":"checked dry-run"}`, "Sec-Fetch-Site", "same-origin"); w.Code != http.StatusNoContent {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
	if n := next(); n["event"] != approval.EventApproved || n["plan_id"] != plan.ID {
		t.Fatalf("approved notice: %v", n)
	}
	// The agent port never serves the review page or API.
	data := h.DataHandler()
	for _, path := range []string{link.RequestURI(), "/approvals/" + plan.ID} {
		if w := send(data, "alice", "GET", path, ""); w.Code != http.StatusNotFound {
			t.Errorf("data plane %s: %d", path, w.Code)
		}
	}
}

// TestConsoleDeepLinkWiring: the console reads ?plan=, keeps it across
// sign-in and opens the plan; the parser itself is unit tested with
// `npm test` (web/src/lib/deeplink.test.ts).
func TestConsoleDeepLinkWiring(t *testing.T) {
	app := consoleSource(t)
	for _, want := range []string{"planFromSearch(window.location.search)", "searchWithoutPlan(", "pendingPlanKey", "sessionStorage", "/approvals/"} {
		if !strings.Contains(app, want) {
			t.Errorf("console sources lack %s", want)
		}
	}
}
