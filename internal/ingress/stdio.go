package ingress

import (
	"context"
	"io"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

var mcpStdioResponseBytes, _ = otel.Meter("airlock").Int64Histogram(
	"airlock.mcp.stdio.message.bytes",
	metric.WithUnit("By"),
	metric.WithDescription("MCP message bytes written to stdout, including newline framing"),
)

type measuredStdioWriter struct {
	io.Writer
	ctx context.Context
}

func (w measuredStdioWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if n > 0 {
		mcpStdioResponseBytes.Record(w.ctx, int64(n))
	}
	return n, err
}

func (measuredStdioWriter) Close() error { return nil }

// StdioTransport measures the bytes written by the SDK to stdout.
func StdioTransport(ctx context.Context) mcp.Transport {
	return &mcp.IOTransport{Reader: os.Stdin, Writer: measuredStdioWriter{Writer: os.Stdout, ctx: ctx}}
}
