package ingress

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestOptimizedDiscoveryActivationOverMCP(t *testing.T) {
	c := catalog(t)
	s := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, broker.Principal{}, false, nil)
	s.ConfigureOptimization(OptimizationSettings{CompactDescriptions: true, Artifacts: true})
	s.Search = &ToolSearch{}
	s.Sync(nil)
	handler := HTTP{Agent: Tokens{"token": {Subject: "reader"}}, Server: s.MCP}.Handler()
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set(SessionHeader, "stable-session")
		handler.ServeHTTP(w, r)
	})
	client := connect(t, wrapped, "token")
	before, err := client.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range before.Tools {
		if tool.Name == "k8s.read" {
			t.Fatal("hidden tool listed before discovery")
		}
	}
	direct, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: CallToolTool, Arguments: map[string]any{"name": "k8s.read", "arguments": map[string]any{}}})
	if err != nil || direct.IsError {
		t.Fatalf("direct call before discovery: %v %v", direct, err)
	}
	result, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: SearchToolsTool, Arguments: map[string]any{"query": "read"}})
	if err != nil || result.IsError {
		t.Fatalf("search failed: %v %v", result, err)
	}
	after, err := client.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tool := range after.Tools {
		found = found || tool.Name == "k8s.read"
	}
	if !found {
		t.Fatal("discovered tool not activated")
	}
}

func TestCompositeThreeReadsOverMCP(t *testing.T) {
	c := catalog(t)
	var downstream atomic.Int32
	pipeline := broker.NewPipeline(func(context.Context, *broker.Call) (*broker.Result, error) {
		downstream.Add(1)
		return &broker.Result{Data: map[string]any{"ok": true}, Trusted: true}, nil
	}, exports.Middleware(func(context.Context) exports.View { return c }))
	s := NewServer(pipeline, func() broker.CapabilityCatalog { return c }, broker.Principal{}, false, nil)
	plan := broker.Composite{
		Name: "gateway.composite.pod_diagnosis", Description: "Fetch pod status, events and logs.",
		InputSchema: map[string]any{"type": "object"},
		Steps: []broker.CompositeStep{
			{ID: "pod", Tool: "k8s.read"},
			{ID: "events", Tool: "k8s.read", DependsOn: []string{"pod"}},
			{ID: "logs", Tool: "k8s.read", DependsOn: []string{"pod"}},
		},
	}
	s.ConfigureOptimization(OptimizationSettings{Composites: []broker.Composite{plan}})
	s.Sync(nil)
	client := connect(t, HTTP{Agent: Tokens{"token": {Subject: "reader"}}, Server: s.MCP}.Handler(), "token")
	result, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: plan.Name, Arguments: map[string]any{}})
	if err != nil || result.IsError || downstream.Load() != 3 {
		t.Fatalf("one MCP call should run three reads: result=%v err=%v reads=%d", result, err, downstream.Load())
	}
}
