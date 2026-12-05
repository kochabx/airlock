package ingress

import (
	"airlock/internal/broker"
	"airlock/internal/exports"
	"fmt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"strings"
	"testing"
)

func BenchmarkToolDiscovery(b *testing.B) {
	tools := make([]exports.Tool, 1000)
	for i := range tools {
		tools[i] = exports.Tool{Name: fmt.Sprintf("tools.read_%04d", i), Description: "Read diagnostic data", Access: "read", Upstream: "mock", Tool: "read", InputSchema: map[string]any{"type": "object", "examples": []any{strings.Repeat("example ", 100)}}}
	}
	c, err := exports.Compile(exports.Spec{Upstreams: map[string]bool{"mock": true}, Tools: tools})
	if err != nil {
		b.Fatal(err)
	}
	for _, optimized := range []bool{false, true} {
		b.Run(fmt.Sprintf("optimized=%t", optimized), func(b *testing.B) {
			s := NewServer(nil, func() broker.CapabilityCatalog { return c }, broker.Principal{}, false, nil)
			s.Search = &ToolSearch{Optimized: optimized}
			s.Sync(nil)
			request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Arguments: []byte(`{"query":"read diagnostic","limit":8}`)}}
			result := s.searchTools(b.Context(), request)
			bytes := len(result.Content[0].(*mcp.TextContent).Text)

			b.ResetTimer()
			for b.Loop() {
				_ = s.searchTools(b.Context(), request)
			}
			b.ReportMetric(float64(bytes), "response-bytes")
		})
	}
}
