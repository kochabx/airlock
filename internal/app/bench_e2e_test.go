package app

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/dataplane/canonicalizer"
	"github.com/kochabx/airlock/internal/dataplane/connector"
	"github.com/kochabx/airlock/internal/dataplane/egress"
	bindpkg "github.com/kochabx/airlock/internal/dataplane/binding"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	ingressmcp "github.com/kochabx/airlock/internal/ingress/mcp"
	"github.com/kochabx/airlock/internal/dataplane/policy"

	"github.com/kochabx/airlock/internal/storage/memstore"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestBenchE2E is the layered end-to-end benchmark behind `make bench-e2e`.
// An MCP client calls a mock MCP server over loopback Streamable HTTP,
// either directly (L0) or through a gateway that adds one group of
// controls per layer:
//
//	L0 direct: client → mock MCP server
//	L1 ingress: + Streamable HTTP ingress, bearer token authentication, binding lookup, quotas
//	L2 canonical: + export schema validation, shell canonicalization
//	L3 policy: + four-layer OPA policy, fail-closed hash-chained audit
//	L4 full: + approval gate, egress DLP and injection scan, execution control
//
// Every layer is measured with two payloads (300 B and 6 KB of log lines)
// and at concurrency 1, 4, 16 and 64. It reports p50/p95/p99 latency, the
// p50 delta over L0, throughput, heap bytes and allocations per call
// (client, gateway and mock server share the process, so compare deltas)
// and the process RSS. AIRLOCK_BENCH_OUT writes the Markdown table to a
// file. The test is skipped unless AIRLOCK_BENCH_E2E is set.
func TestBenchE2E(t *testing.T) {
	if os.Getenv("AIRLOCK_BENCH_E2E") == "" {
		t.Skip("set AIRLOCK_BENCH_E2E=1 or run `make bench-e2e`")
	}
	calls := benchEnvInt("AIRLOCK_BENCH_CALLS", 3000)
	levels := benchEnvList("AIRLOCK_BENCH_CONCURRENCY", []int{1, 4, 16, 64})
	payloads := []struct {
		name string
		size int
	}{{"300 B", 300}, {"6 KB", 6 << 10}}

	var rows []benchRow
	for _, payload := range payloads {
		upstream := startMockMCP(t, benchLog(payload.size))
		for layer := range 5 {
			endpoint, tool := upstream+"/mcp", "run_command"
			if layer > 0 {
				endpoint, tool = startBenchGateway(t, layer, upstream+"/mcp"), "ops.run"
			}
			for _, workers := range levels {
				row := driveBench(t, endpoint, tool, workers, calls)
				row.payload, row.layer, row.workers = payload.name, layer, workers
				rows = append(rows, row)
				t.Logf("%s L%d c=%d p50=%.3fms p99=%.3fms qps=%.0f", row.payload, layer, workers, row.p50, row.p99, row.qps)
			}
		}
	}
	table := benchTable(rows)
	t.Log("\n" + table)
	if out := os.Getenv("AIRLOCK_BENCH_OUT"); out != "" {
		if err := os.WriteFile(out, []byte(table), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

const benchToken = "bench-token-0123456789abcdef"

type benchRow struct {
	payload        string
	layer, workers int
	p50, p95, p99  float64 // milliseconds
	qps            float64
	bytesPerCall   float64
	allocsPerCall  float64
	rssMiB         float64
}

// benchLog returns about size bytes of application log lines carrying the
// IPs, e-mail addresses and tokens egress DLP looks for.
func benchLog(size int) string {
	var b strings.Builder
	for i := 0; b.Len() < size; i++ {
		fmt.Fprintf(&b, "2026-12-07T10:%02d:%02dZ level=info msg=\"request served\" user=user%d@example.com ip=10.0.%d.%d "+
			"path=/api/orders/%d token=tok_%08x duration=%dms\n", i/60%60, i%60, i, i%250, i*7%250, i, i*2654435761, i%97)
	}
	return b.String()[:size]
}

// startMockMCP serves one run_command tool returning body over Streamable
// HTTP on a loopback port.
func startMockMCP(t *testing.T, body string) string {
	server := mcp.NewServer(&mcp.Implementation{Name: "mock", Version: "1"}, nil)
	server.AddTool(&mcp.Tool{
		Name:        "run_command",
		Description: "Run a diagnostic command on a host.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"command": map[string]any{"type": "string"}, "host": map[string]any{"type": "string"}},
		},
	}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: body}}}, nil
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	mux := http.NewServeMux()
	mux.Handle("/mcp", handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

// startBenchGateway serves /mcp through a gateway with the controls of
// layer 1–4, in the order the production pipeline applies them.
func startBenchGateway(t *testing.T, layer int, upstream string) string {
	ctx := t.Context()
	schema := map[string]any{
		"type":                 "object",
		"properties":           map[string]any{"command": map[string]any{"type": "string"}, "host": map[string]any{"type": "string"}},
		"required":             []any{"command", "host"},
		"additionalProperties": false,
	}
	catalog, err := bindpkg.Compile(bindpkg.Spec{
		Upstreams: map[string]bool{"ops": true},
		Tools: []bindpkg.Tool{{
			Name: "ops.run", Description: "Run a diagnostic command on a host.", Upstream: "ops", Tool: "run_command",
			Access: "read", Scope: "upstream", InputSchema: schema,
			Canonical: &broker.CanonicalSpec{Kind: "shell", Arg: "command"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	source := connector.NewMCP(connector.Upstream{Transport: broker.TransportHTTP, Endpoint: upstream, MaxConcurrency: 256})
	source.SchemaPins = map[string]string{"run_command": "pending"}
	if err := source.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = source.Stop() })
	_, hashes, err := source.Inventory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source.SetPins(map[string]string{"run_command": hashes["run_command"]})

	terminal := func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
		return source.Invoke(ctx, call, broker.SecretLease{})
	}
	view := func(context.Context) bindpkg.View { return catalog }
	quota := connector.QuotaMiddleware(&connector.LocalLimiter{}, connector.Quotas{PerPrincipal: 1 << 30, Global: 1 << 30})
	var middleware []broker.Middleware
	switch layer {
	case 1:
		middleware = []broker.Middleware{benchBind(catalog), quota}
	case 2:
		middleware = []broker.Middleware{bindpkg.Middleware(view), canonicalizer.Middleware(canonicalizer.Canonicalizer{}), quota}
	default:
		compiled, err := policy.Compile(ctx, []string{"ops.run"}, policy.Source{})
		if err != nil {
			t.Fatal(err)
		}
		engine := policy.NewEngine(compiled)
		t.Cleanup(engine.Close)
		sink, file, err := audit.OpenChain(filepath.Join(t.TempDir(), "audit.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = file.Close() })
		logger := slog.New(slog.DiscardHandler)
		if layer == 3 {
			middleware = []broker.Middleware{
				audit.Middleware(sink, "block", logger),
				bindpkg.Middleware(view),
				canonicalizer.Middleware(canonicalizer.Canonicalizer{}),
				policy.Middleware(engine, nil),
				quota,
			}
			break
		}
		control := connector.NewControl(30, 0, 256, 1<<30)
		middleware = []broker.Middleware{
			audit.Middleware(sink, "block", logger),
			approval.Load(memstore.NewPlanStore(), nil),
			bindpkg.Middleware(view),
			canonicalizer.Middleware(canonicalizer.Canonicalizer{}),
			policy.Middleware(engine, nil),
			quota,
			approval.Gate(memstore.NewPlanStore(), audit.Intent(sink), nil, "", nil, nil),
			egress.Middleware(egress.Processor{}),
			connector.ResilienceMiddleware(func(context.Context, string) *connector.Control { return control }),
		}
	}
	pipeline := broker.NewPipeline(terminal, middleware...)
	server := ingressmcp.NewServer(pipeline, func() broker.CapabilityIndex { return catalog }, broker.Principal{}, false, nil)
	principal := broker.Principal{Subject: "bench", Agent: "bench"}
	h := httpserver.Server{Data: httpserver.DataPlaneConfig{Agent: httpserver.Tokens{benchToken: principal}, Server: server.MCP}}
	srv := httptest.NewServer(h.DataHandler())
	t.Cleanup(srv.Close)
	return srv.URL + "/mcp"
}

// benchBind resolves the binding and decodes arguments without schema
// validation: what L1 needs for quotas and the downstream call.
func benchBind(cat *bindpkg.Index) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			binding, ok := cat.Lookup(call.Kind, call.Name)
			if !ok {
				return nil, broker.Deny(broker.OutcomeRejected, "unknown_tool", "tool is not exposed")
			}
			call.Binding, call.Access = binding.Meta, binding.Meta.Access
			if err := json.Unmarshal(call.RawArgs, &call.Args); err != nil {
				return nil, broker.Deny(broker.OutcomeRejected, "invalid_arguments", err.Error())
			}
			return next(ctx, call)
		}
	}
}

type bearerTransport struct{ base http.RoundTripper }

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+benchToken)
	return b.base.RoundTrip(r)
}

// driveBench runs calls calls of tool from workers concurrent MCP sessions
// after a warm-up and measures each call.
func driveBench(t *testing.T, endpoint, tool string, workers, calls int) benchRow {
	ctx := t.Context()
	transport := &http.Transport{MaxIdleConns: 512, MaxIdleConnsPerHost: 512, IdleConnTimeout: time.Minute}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: bearerTransport{transport}}
	sessions := make([]*mcp.ClientSession, workers)
	for i := range sessions {
		session, err := mcp.NewClient(&mcp.Implementation{Name: "bench", Version: "1"}, nil).
			Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: client}, nil)
		if err != nil {
			t.Fatal(err)
		}
		sessions[i] = session
	}
	defer func() {
		for _, s := range sessions {
			_ = s.Close()
		}
	}()
	params := &mcp.CallToolParams{Name: tool, Arguments: map[string]any{
		"command": "journalctl -u orders --since -10m | grep -i error | tail -n 50", "host": "web-1",
	}}
	run := func(total int, latencies [][]time.Duration) {
		var next atomic.Int64
		var wg sync.WaitGroup
		for w, session := range sessions {
			wg.Go(func() {
				for next.Add(1) <= int64(total) {
					started := time.Now()
					result, err := session.CallTool(ctx, params)
					elapsed := time.Since(started)
					if err != nil || result.IsError {
						t.Errorf("call failed: %v %v", err, result)
						return
					}
					if latencies != nil {
						latencies[w] = append(latencies[w], elapsed)
					}
				}
			})
		}
		wg.Wait()
	}
	run(max(calls/10, workers*4), nil)
	if t.Failed() {
		t.FailNow()
	}
	goruntime.GC()
	latencies := make([][]time.Duration, workers)
	var before, after goruntime.MemStats
	goruntime.ReadMemStats(&before)
	started := time.Now()
	run(calls, latencies)
	elapsed := time.Since(started)
	goruntime.ReadMemStats(&after)
	if t.Failed() {
		t.FailNow()
	}
	all := slices.Concat(latencies...)
	slices.Sort(all)
	pct := func(p float64) float64 {
		return float64(all[min(len(all)-1, int(p*float64(len(all))))].Microseconds()) / 1000
	}
	return benchRow{
		p50: pct(0.50), p95: pct(0.95), p99: pct(0.99),
		qps:           float64(len(all)) / elapsed.Seconds(),
		bytesPerCall:  float64(after.TotalAlloc-before.TotalAlloc) / float64(len(all)),
		allocsPerCall: float64(after.Mallocs-before.Mallocs) / float64(len(all)),
		rssMiB:        benchRSS(),
	}
}

// benchRSS is the resident set size in MiB (Linux; 0 elsewhere).
func benchRSS() float64 {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(status)) {
		if value, ok := strings.CutPrefix(line, "VmRSS:"); ok {
			kb, _ := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(value), " kB"), 64)
			return kb / 1024
		}
	}
	return 0
}

var benchLayers = [...]string{"L0 direct", "L1 ingress+auth+quota", "L2 +schema+canonical", "L3 +OPA+audit", "L4 full"}

func benchTable(rows []benchRow) string {
	base := map[string]benchRow{}
	for _, r := range rows {
		if r.layer == 0 {
			base[r.payload+"/"+strconv.Itoa(r.workers)] = r
		}
	}
	var b strings.Builder
	b.WriteString("| Payload | Layer | Concurrency | p50 ms | p95 ms | p99 ms | Δp50 vs L0 ms | QPS | KiB/call | allocs/call | RSS MiB |\n")
	b.WriteString("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, r := range rows {
		l0 := base[r.payload+"/"+strconv.Itoa(r.workers)]
		fmt.Fprintf(&b, "| %s | %s | %d | %.3f | %.3f | %.3f | %+.3f | %.0f | %.1f | %.0f | %.0f |\n",
			r.payload, benchLayers[r.layer], r.workers, r.p50, r.p95, r.p99, r.p50-l0.p50, r.qps,
			r.bytesPerCall/1024, r.allocsPerCall, r.rssMiB)
	}
	return b.String()
}

func benchEnvInt(name string, fallback int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil && n > 0 {
		return n
	}
	return fallback
}

func benchEnvList(name string, fallback []int) []int {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	var out []int
	for field := range strings.SplitSeq(raw, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(field)); err == nil && n > 0 {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return fallback
	}
	return out
}
