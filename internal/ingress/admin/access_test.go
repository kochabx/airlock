package admin_test

import (
	"encoding/json/v2"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/storage/planstore"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func accessOptions(p broker.Principal) broker.GrantOptions {
	return broker.GrantOptions{Environments: []string{"staging"}, Upstreams: []string{"k8s"}, Scopes: map[string]broker.ScopeGrantOptions{"namespace": {Values: []string{"orders"}}}}
}

// TestAccessIsSelfService: any signed-in requester sees its own options and
// opens windows only for itself; reviewers no longer open windows for others.
func TestAccessIsSelfService(t *testing.T) {
	desk := approval.GrantDesk{Store: planstore.NewMemory(), Options: accessOptions, TOTP: approval.InsecureAcceptAnyTOTP()}
	h := HTTP{
		Agent:     Tokens{"agent-token": {Subject: "agent"}},
		Reviewer:  Tokens{"alice": {Subject: "alice", Roles: []string{"sre"}, SystemRoles: []string{iam.RoleApprover}}},
		Requester: Tokens{"dev-token": {Subject: "dev"}},
		Server:    mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Grants:    desk, Audit: &audit.JSONL{Writer: io.Discard}, Limits: RateLimits{Review: 1000},
	}.Handler()

	w := send(h, "dev-token", "GET", "/access/options", "")
	var opts broker.GrantOptions
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &opts) != nil || opts.Subject != "dev" || opts.Upstreams[0] != "k8s" {
		t.Fatalf("options: %d %s", w.Code, w.Body)
	}
	if w := send(h, "", "GET", "/access/options", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous options: %d", w.Code)
	}
	body := `{"environment":"staging","scopes":{"namespace":["orders"]},"ttlSeconds":600,"reason":"INC-1"}`
	if w := send(h, "dev-token", "POST", "/access", strings.Replace(body, "{", `{"subject":"someone-else",`, 1)); w.Code != http.StatusBadRequest {
		t.Fatalf("subject in body accepted: %d", w.Code)
	}
	if w := send(h, "dev-token", "POST", "/access", strings.Replace(body, "staging", "production", 1)); w.Code != http.StatusConflict {
		t.Fatalf("environment outside the options: %d %s", w.Code, w.Body)
	}
	w = send(h, "dev-token", "POST", "/access", body)
	var created struct {
		ID string `json:"id"`
	}
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &created) != nil {
		t.Fatalf("request: %d %s", w.Code, w.Body)
	}
	if g, _ := desk.Store.GetGrant(t.Context(), created.ID); g.Subject != "dev" || g.RequestedBy != "dev" {
		t.Fatalf("window not bound to the requester: %+v", g)
	}
	if w := send(h, "alice", "POST", "/grants", body); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("reviewer opened a window for someone: %d", w.Code)
	}
	if w := send(h, "dev-token", "GET", "/access", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), created.ID) {
		t.Fatalf("own windows: %d %s", w.Code, w.Body)
	}
	if w := send(h, "dev-token", "POST", "/access/"+created.ID+"/revoke", ""); w.Code != http.StatusNoContent {
		t.Fatalf("withdraw: %d %s", w.Code, w.Body)
	}
}

// TestAccessTools: an agent lists its options and requests a window for
// itself over MCP; values outside its options are refused.
func TestAccessTools(t *testing.T) {
	c := catalog(t)
	server := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, broker.Principal{}, false, nil)
	desk := approval.GrantDesk{Store: planstore.NewMemory(), Options: accessOptions, TOTP: approval.InsecureAcceptAnyTOTP()}
	server.Access = &Access{Desk: desk, Audit: &audit.JSONL{Writer: io.Discard}}
	server.Sync(nil)
	handler := HTTP{Agent: Tokens{"bot-token": {Subject: "sre-bot"}}, Server: server.MCP}.Handler()
	bot := connect(t, handler, "bot-token")

	call := func(name string, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		r, err := bot.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := call(AccessOptionsTool, map[string]any{}); r.IsError || !strings.Contains(text(r), `"subject":"sre-bot"`) {
		t.Fatalf("options: %s", text(r))
	}
	args := map[string]any{"environment": "staging", "upstreams": []string{"k8s"}, "ttlSeconds": 600, "reason": "INC-9"}
	r := call(RequestAccessTool, args)
	if r.IsError {
		t.Fatalf("request: %s", text(r))
	}
	grants, _ := desk.Store.Grants(t.Context(), "sre-bot")
	if len(grants) != 1 || grants[0].RequestedBy != "sre-bot" || grants[0].State != plans.GrantPending {
		t.Fatalf("window: %+v", grants)
	}
	args["upstreams"] = []string{"db"}
	if r := call(RequestAccessTool, args); !r.IsError || !strings.Contains(text(r), "not available") {
		t.Fatalf("upstream outside options: %s", text(r))
	}
}

func text(r *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range r.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			b.WriteString(t.Text)
		}
	}
	return b.String()
}
