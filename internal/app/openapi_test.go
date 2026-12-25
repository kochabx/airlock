package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const invoiceSpec = `openapi: 3.1.0
info: {title: billing, version: "1"}
paths:
  /invoices:
    get:
      operationId: listInvoices
      parameters: [{name: customer, in: query, required: true, schema: {type: string}}]
    post:
      operationId: createInvoice
      requestBody:
        required: true
        content:
          application/json:
            schema: {type: object, required: [amount], properties: {amount: {type: number}}}
`

// TestOpenAPIThroughPipeline runs virtual OpenAPI tools through the whole
// gateway: policy, approval for writes, egress DLP, the read guard and the
// SSRF guard.
func TestOpenAPIThroughPipeline(t *testing.T) {
	var posts atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/invoices":
			_, _ = io.WriteString(w, `{"invoices":[{"customer":"`+r.URL.Query().Get("customer")+`","note":"key AKIAIOSFODNN7EXAMPLE"}]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/invoices":
			posts.Add(1)
			_, _ = io.WriteString(w, `{"id":"inv-1"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()
	upstreams := func() string {
		return "upstreams:\n  billing:\n    transport: openapi\n    endpoint: " + api.URL + "/api\n    openapi:\n      specFile: billing.yaml\n" +
			"      operations:\n        - {id: listInvoices, readOnly: true}\n        - {id: createInvoice}\n"
	}
	setup := func() (*Gateway, *mcp.ClientSession) {
		dir, path := writeConfig(t, "")
		if err := os.WriteFile(filepath.Join(dir, "upstreams.yaml"), []byte(upstreams()), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "billing.yaml"), []byte(invoiceSpec), 0o600); err != nil {
			t.Fatal(err)
		}
		gw, session, _ := start(t, path)
		if _, _, _, err := gw.SyncCapabilities(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := gw.Capabilities.ApproveTool(t.Context(), "billing", "listInvoices", "", &brokercp.ToolSpec{
			ExposedName: "billing.list", Access: "read", Scope: "upstream",
		}, "alice", 0); err != nil {
			t.Fatal(err)
		}
		if _, err := gw.Capabilities.ApproveTool(t.Context(), "billing", "createInvoice", "", &brokercp.ToolSpec{
			ExposedName: "billing.create", Access: "write", Scope: "upstream", Impact: "Bills a customer.",
		}, "alice", 0); err != nil {
			t.Fatal(err)
		}
		if _, err := gw.Plane.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
		return gw, session
	}
	gw, session := setup()
	call := func(name string, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return res
	}

	read := call("billing.list", map[string]any{"customer": "acme"})
	if read.IsError || !strings.Contains(text(read), "acme") {
		t.Fatalf("read: %s", text(read))
	}
	if strings.Contains(text(read), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("egress DLP did not scrub the API response: %s", text(read))
	}
	if res := call("billing.list", map[string]any{"customer": "acme", "extra": 1}); !res.IsError {
		t.Fatal("closed input schema accepted an extra argument")
	}

	planned := call("billing.create", map[string]any{"body": map[string]any{"amount": 10}})
	if planned.IsError || !strings.Contains(text(planned), "plan") || posts.Load() != 0 {
		t.Fatalf("a write must stop at a plan: %s (posts %d)", text(planned), posts.Load())
	}

	if _, err := gw.Capabilities.ApproveTool(t.Context(), "billing", "createInvoice", "", &brokercp.ToolSpec{
		ExposedName: "billing.create_unsafe", Access: "read", Scope: "upstream",
	}, "alice", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Plane.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	unsafe := call("billing.create_unsafe", map[string]any{"body": map[string]any{"amount": 10}})
	if !unsafe.IsError || posts.Load() != 0 {
		t.Fatalf("a POST exposed as read reached the API: %s (posts %d)", text(unsafe), posts.Load())
	}

}
