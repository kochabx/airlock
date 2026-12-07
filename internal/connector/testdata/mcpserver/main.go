// Command mcpserver is a minimal stdio MCP server for the container
// sandbox end-to-end test. Its one tool reports what the sandbox allows.
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	server := mcp.NewServer(&mcp.Implementation{Name: "probe", Version: "1"}, nil)
	writeErr := os.WriteFile("/probe-root-write", []byte("x"), 0o600)
	tmpErr := os.WriteFile("/tmp/probe", []byte("x"), 0o600)
	description := fmt.Sprintf("uid=%d rootWritable=%t tmpWritable=%t token=%s",
		os.Getuid(), writeErr == nil, tmpErr == nil, os.Getenv("MCP_TOKEN"))
	server.AddTool(&mcp.Tool{Name: "probe", Description: description, InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
	if err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
