package ingress

import (
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"airlock/internal/approval"
	"airlock/internal/audit"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"airlock/internal/broker"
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
		Store:     approval.NewMemory(),
		Notifiers: []approval.Notifier{approval.Webhook{Kind: "webhook", URL: hook.URL, Events: []string{approval.EventApprovalRequested, approval.EventApproved}}},
		ReviewURL: "https://gw.example:9443/ui/",
	}
	plan, err := store.Create(t.Context(), approval.Plan{Owner: "agent", Tool: "k8s.scale", Impact: "orders/web replicas 3→5", DryRun: "replicas: 3 -> 5", NeedsApproval: true, Hash: "h", Expires: time.Now().Add(time.Minute)})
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
		Reviewer:  Tokens{"alice": {Subject: "alice", Roles: []string{"sre", broker.RoleApprover}}},
		AdminAuth: Tokens{"admin-token": {Subject: "admin", Roles: []string{broker.RoleAdmin}}},
		Admin:     fakeAdmin{}, Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Plans: approval.Desk{Store: store}, Audit: &audit.JSONL{Writer: io.Discard},
		Limits: RateLimits{Review: 1000, Admin: 1000}, UI: true, AdminListen: "127.0.0.1:9443",
	}
	management := h.ManagementHandler()
	page := send(management, "", "GET", link.RequestURI(), "")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `<script src="/ui/deeplink.js" defer></script>`) {
		t.Fatalf("console deep link: %d", page.Code)
	}
	if w := send(management, "", "GET", "/ui?plan="+plan.ID, ""); w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/ui/?plan="+plan.ID {
		t.Fatalf("redirect dropped the plan: %d %q", w.Code, w.Header().Get("Location"))
	}
	view := send(management, "alice", "GET", "/approvals/"+plan.ID, "")
	var shown approval.Plan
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

func TestConsoleDeepLinkWiring(t *testing.T) {
	index, err := consolePage()
	if err != nil {
		t.Fatal(err)
	}
	app := consoleScript(t)
	page := string(index)
	if i, j := strings.Index(page, "/ui/deeplink.js"), strings.Index(page, "/ui/js/main.js"); i < 0 || j < i {
		t.Fatal("deeplink.js must load before the console modules")
	}
	for _, id := range []string{"plan-dryrun", "plan-impact", "plan-quorum", "plan-totp"} {
		if !strings.Contains(page, `id="`+id+`"`) {
			t.Errorf("plan detail lacks #%s", id)
		}
	}
	for _, want := range []string{"planFromSearch(window.location.search)", "searchWithoutPlan(", "openPendingPlan", `showTab("approvals")`, "scrollIntoView"} {
		if !strings.Contains(app, want) {
			t.Errorf("console modules lack %s", want)
		}
	}
}

// TestDeepLinkParsing runs the console's own parser under Node when it is
// installed (CI images without Node skip it; the wiring test still runs).
func TestDeepLinkParsing(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	dir := t.TempDir()
	src, _ := uiFiles.ReadFile("ui/deeplink.js")
	if err := os.WriteFile(filepath.Join(dir, "deeplink.js"), src, 0o600); err != nil {
		t.Fatal(err)
	}
	script := `
const assert = require("assert");
const { planFromSearch, searchWithoutPlan } = require("./deeplink.js");
const id = "0190b4c8-0000-7000-8000-00000000000a";
assert.strictEqual(planFromSearch("?plan=" + id), id);
assert.strictEqual(planFromSearch("?tab=x&plan=" + id.toUpperCase()), id);
assert.strictEqual(planFromSearch("?plan=%20" + id + "%20"), id);
assert.strictEqual(planFromSearch(""), "");
assert.strictEqual(planFromSearch("?plan="), "");
assert.strictEqual(planFromSearch("?plan=../admin/reload"), "");
assert.strictEqual(planFromSearch("?plan=" + id + "/reject"), "");
assert.strictEqual(planFromSearch("?plan=<img src=x>"), "");
assert.strictEqual(planFromSearch(undefined), "");
assert.strictEqual(searchWithoutPlan("?plan=" + id), "");
assert.strictEqual(searchWithoutPlan("?lang=zh&plan=" + id + "&tab=a"), "?lang=zh&tab=a");
console.log("ok");
`
	cmd := exec.Command(node, "-e", script)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("node: %v\n%s", err, out)
	}
}
