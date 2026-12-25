package mcp

import (
	"github.com/kochabx/airlock/internal/broker"
	bindpkg "github.com/kochabx/airlock/internal/dataplane/binding"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"testing"
)

func TestOptimizedSearchAliasesAndPermissions(t *testing.T) {
	c, err := bindpkg.Compile(bindpkg.Spec{Upstreams: map[string]bool{"mock": true}, Tools: []bindpkg.Tool{
		{Name: "pods.logs", Description: "Container output", Upstream: "mock", Tool: "logs", Access: "read", Aliases: []string{"Pod 日志"}, Keywords: []string{"容器 logs"}, InputSchema: map[string]any{"type": "object"}},
		{Name: "pods.secret", Description: "Container output", Upstream: "mock", Tool: "secret", Access: "read", Aliases: []string{"Pod 日志"}, InputSchema: map[string]any{"type": "object"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AssignRoles(func(b bindpkg.Binding) []string {
		if b.Meta.Name == "pods.secret" {
			return []string{"sre"}
		}
		return []string{"reader", "sre"}
	}); err != nil {
		t.Fatal(err)
	}
	s := NewServer(echoPipeline(c), func() broker.CapabilityIndex { return c }, broker.Principal{}, false, nil)
	s.Search = &ToolSearch{}
	s.Sync(nil)
	client := connect(t, httpserver.Server{Data: httpserver.DataPlaneConfig{
		Agent:  httpserver.Tokens{"token": {Subject: "reader", Roles: []string{"reader"}}},
		Server: s.MCP,
	}}.Handler(), "token")
	for _, query := range []string{"Pod 日志", "容器 logs", "pods.logs"} {
		result, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: SearchToolsTool, Arguments: map[string]any{"query": query}})
		if err != nil || result.IsError {
			t.Fatalf("%s: %v %v", query, result, err)
		}
		hits := result.StructuredContent.(map[string]any)["tools"].([]any)
		if len(hits) != 1 || hits[0].(map[string]any)["name"] != "pods.logs" {
			t.Fatalf("%s: %v", query, hits)
		}
	}
}
