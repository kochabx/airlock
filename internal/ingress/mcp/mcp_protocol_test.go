package mcp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestModernMCPOverHTTP(t *testing.T) {
	const version = "2026-07-28"
	c := catalog(t)
	s := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, broker.Principal{}, false, nil)
	h := httpserver.Server{Data: httpserver.DataPlaneConfig{
		Agent:  httpserver.Tokens{"reader": {Subject: "reader", Roles: []string{"reader"}}},
		Server: s.MCP,
	}}.Handler()
	server := httptest.NewServer(h)
	defer server.Close()

	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Mcp-Protocol-Version") != version || r.Header.Get("Mcp-Method") == "initialize" ||
			r.Header.Get("Mcp-Session-Id") != "" {
			t.Errorf("expected stateless MCP request, got headers %v", r.Header)
		}
		r.Header.Set("Authorization", "Bearer reader")
		return http.DefaultTransport.RoundTrip(r)
	})}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(
		t.Context(), &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: client},
		&mcp.ClientSessionOptions{ProtocolVersion: version},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	tools, err := session.ListTools(t.Context(), nil)
	if err != nil || len(tools.Tools) != 1 || tools.Tools[0].Name != "k8s.read" {
		t.Fatalf("tools/list: %v, %v", tools, err)
	}
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "k8s.read"})
	if err != nil || result.IsError {
		t.Fatalf("tools/call: %v, %v", result, err)
	}
}
