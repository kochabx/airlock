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
	upstreams := func(allowPrivate bool) string {
		flag := ""
		if allowPrivate {
			flag = "      allowPrivateNetwork: true\n"
		}
		return "upstreams:\n  billing:\n    transport: openapi\n    endpoint: " + api.URL + "/api\n    openapi:\n      specFile: billing.yaml\n" + flag +
			"      operations:\n        - {id: listInvoices, readOnly: true}\n        - {id: createInvoice}\n"
	}
	exports := `tools:
  - name: billing.list
    description: List invoices of a customer.
    upstream: billing
    tool: listInvoices
    access: read
    scope: upstream
    inputSchema: {type: object, properties: {customer: {type: string}}, required: [customer], additionalProperties: false}
  - name: billing.create
    description: Create an invoice.
    upstream: billing
    tool: createInvoice
    access: write
    scope: upstream
    impact: Bills a customer.
    inputSchema:
      type: object
      properties: {body: {type: object, properties: {amount: {type: number}}, required: [amount], additionalProperties: false}}
      required: [body]
      additionalProperties: false
  - name: billing.create_unsafe
    description: Create an invoice, wrongly exposed as a read.
    upstream: billing
    tool: createInvoice
    access: read
    scope: upstream
    inputSchema: {type: object, properties: {body: {type: object}}, additionalProperties: false}
`
	setup := func(allowPrivate bool) *mcp.ClientSession {
		dir, path := writeConfig(t, exports)
		if err := os.WriteFile(filepath.Join(dir, "upstreams.yaml"), []byte(upstreams(allowPrivate)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "billing.yaml"), []byte(invoiceSpec), 0o600); err != nil {
			t.Fatal(err)
		}
		_, session, _ := start(t, path)
		return session
	}
	session := setup(true)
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

	unsafe := call("billing.create_unsafe", map[string]any{"body": map[string]any{"amount": 10}})
	if !unsafe.IsError || posts.Load() != 0 {
		t.Fatalf("a POST exposed as read reached the API: %s (posts %d)", text(unsafe), posts.Load())
	}

	// Without allowPrivateNetwork the loopback API is out of reach.
	blocked := setup(false)
	res, err := blocked.CallTool(t.Context(), &mcp.CallToolParams{Name: "billing.list", Arguments: map[string]any{"customer": "acme"}})
	if err != nil || !res.IsError {
		t.Fatalf("SSRF guard: %v %s", err, text(res))
	}
}
