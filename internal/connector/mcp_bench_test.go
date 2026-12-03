package connector

import (
	"context"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// benchSource connects an MCP client to an in-memory server exposing 40
// tools, one of them pinned, the way a real downstream would.
func benchSource(b *testing.B) *MCP {
	server := mcp.NewServer(&mcp.Implementation{Name: "bench", Version: "1"}, nil)
	for i := range 40 {
		server.AddTool(&mcp.Tool{Name: "tool" + string(rune('a'+i%26)) + string(rune('a'+i/26)), Description: "A downstream tool.", InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
		})
	}
	st, ct := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(b.Context(), st, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { serverSession.Close() })
	session, err := mcp.NewClient(&mcp.Implementation{Name: "bench", Version: "1"}, nil).Connect(b.Context(), ct, nil)
	if err != nil {
		b.Fatal(err)
	}
	source := NewMCP(Upstream{})
	source.session = session
	source.SchemaPins = map[string]string{"toolaa": "pending"}
	hashes, err := source.SchemaHashes(b.Context())
	if err != nil {
		b.Fatal(err)
	}
	source.SchemaPins = map[string]string{"toolaa": hashes["toolaa"]}
	source.paused.Delete("toolaa")
	b.Cleanup(func() { source.Stop() })
	return source
}

// BenchmarkMCPCallPinned measures one call to a pinned downstream tool.
func BenchmarkMCPCallPinned(b *testing.B) {
	source := benchSource(b)
	ctx := context.Background()
	for b.Loop() {
		if _, err := source.Call(ctx, "toolaa", nil); err != nil {
			b.Fatal(err)
		}
	}
}
