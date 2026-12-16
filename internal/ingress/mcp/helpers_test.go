package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func catalog(t testing.TB) *exports.Catalog {
	schema := map[string]any{"type": "object", "additionalProperties": false}
	c, err := exports.Compile(exports.Spec{
		Upstreams: map[string]bool{"k8s": true},
		Tools: []exports.Tool{
			{Name: "k8s.read", Description: "Read.", Upstream: "k8s", Tool: "read", Access: "read", InputSchema: schema},
			{Name: "k8s.admin", Description: "Admin only.", Upstream: "k8s", Tool: "admin", Access: "read", InputSchema: schema},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AssignRoles(func(b exports.Binding) []string {
		if b.Meta.Name == "k8s.admin" {
			return []string{"sre"}
		}
		return []string{"reader", "sre"}
	}); err != nil {
		t.Fatal(err)
	}
	return c
}

func echoPipeline(c *exports.Catalog) *broker.Pipeline {
	terminal := func(_ context.Context, call *broker.Call) (*broker.Result, error) {
		return &broker.Result{Data: map[string]any{"subject": call.Principal.Subject, "tenant": call.Principal.Tenant}, Trusted: true}, nil
	}
	return broker.NewPipeline(terminal, exports.Middleware(func(context.Context) exports.View { return c }))
}

func connect(t testing.TB, handler http.Handler, token string) *mcp.ClientSession {
	t.Helper()
	return connectMCP(t, handler, token, nil)
}

func connectMCP(t testing.TB, handler http.Handler, token string, opts *mcp.ClientSessionOptions) *mcp.ClientSession {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		r.Header.Set("Authorization", "Bearer "+token)
		return http.DefaultTransport.RoundTrip(r)
	})}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: client, DisableStandaloneSSE: true}, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
