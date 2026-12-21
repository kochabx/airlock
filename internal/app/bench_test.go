package app

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/canonicalizer"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/egress"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/policy"

	"github.com/kochabx/airlock/internal/storage/memstore"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// BenchmarkPipelineOverhead measures the gateway's own cost per call: schema
// validation, shell canonicalization, four-layer OPA, audit, quotas, egress
// DLP and execution control, with an in-process downstream.
func BenchmarkPipelineOverhead(b *testing.B) {
	schema := map[string]any{"type": "object", "properties": map[string]any{"command": map[string]any{"type": "string"}, "host": map[string]any{"type": "string"}}, "additionalProperties": false}
	catalog, err := exports.Compile(exports.Spec{
		Upstreams: map[string]bool{"ops": true},
		Tools:     []exports.Tool{{Name: "ops.run", Description: "Run.", Upstream: "ops", Tool: "run", Access: "read", Scope: "upstream", InputSchema: schema, Canonical: &broker.CanonicalSpec{Kind: "shell", Arg: "command"}}},
	})
	if err != nil {
		b.Fatal(err)
	}
	compiled, err := policy.Compile(context.Background(), []string{"ops.run"}, policy.Source{})
	if err != nil {
		b.Fatal(err)
	}
	engine := policy.NewEngine(compiled)
	sink := &audit.JSONL{Writer: io.Discard}
	control := connector.NewControl(30, 0, 128, 1000000)
	output := "level=info msg=\"request served\" user=alice@example.com ip=10.0.0.12 token=abc123def456 duration=12ms\n"
	terminal := func(context.Context, *broker.Call) (*broker.Result, error) {
		return &broker.Result{Content: []string{output + output + output}}, nil
	}
	p := broker.NewPipeline(terminal,
		audit.Middleware(sink, "block", slog.New(slog.DiscardHandler)),
		approval.Load(memstore.NewPlanStore(), nil),
		exports.Middleware(func(context.Context) exports.View { return catalog }),
		canonicalizer.Middleware(canonicalizer.Canonicalizer{}),
		policy.Middleware(engine, nil),
		connector.QuotaMiddleware(&connector.LocalLimiter{}, connector.Quotas{}),
		approval.Gate(memstore.NewPlanStore(), audit.Intent(sink), nil, "", nil, nil),
		egress.Middleware(egress.Processor{}),
		connector.ResilienceMiddleware(func(context.Context, string) *connector.Control { return control }),
	)
	raw := []byte(`{"command":"journalctl -u orders --since -10m | grep -i error","host":"web-1"}`)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			call := &broker.Call{Kind: "tool", Name: "ops.run", RawArgs: raw, Timestamp: time.Now(), Principal: broker.Principal{Subject: "bench", Agent: "bench"}}
			if _, err := p.Execute(context.Background(), call); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestStdioRoundTripLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("latency measurement")
	}
	// Raise the per-tool limit (default 10/s) so the measurement shows latency, not throttling.
	_, path := writeConfig(t, strings.Replace(opsTools, "    scope: upstream\n    canonical", "    scope: upstream\n    ratePerSecond: 1000\n    canonical", 1))
	_, session, _ := start(t, path)
	const calls = 300
	started := time.Now()
	for range calls {
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.run", Arguments: map[string]any{"command": "uptime", "host": "web-stg"}})
		if err != nil || result.IsError {
			t.Fatal(err)
		}
	}
	t.Logf("stdio round trip: %d calls, %.2f ms/call", calls, float64(time.Since(started).Microseconds())/1000/calls)
}
