package mcp

import (
	"context"
	"encoding/json/v2"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/exports"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func bigRows(n int) string {
	rows := make([]any, n)
	for i := range rows {
		rows[i] = map[string]any{"message": strings.Repeat("x", 100), "i": i}
	}
	raw, _ := json.Marshal(rows)
	return string(raw)
}

func untrusted(data string) *broker.Result {
	return &broker.Result{
		Text:     data,
		Metadata: map[string]any{"kind": "untrusted_tool_output"},
	}
}

func callTool(t *testing.T, s *Server, name string, args any) *mcp.CallToolResult {
	t.Helper()
	raw, _ := json.Marshal(args)
	result, err := s.callToolInner(t.Context(), &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: name, Arguments: raw}})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// TestLargeWriteResultIsNotShaped: a plan's (write) result reaches the
// agent whole; artifact mode only shapes top-level reads.
func TestLargeWriteResultIsNotShaped(t *testing.T) {
	data := bigRows(300)
	pipeline := broker.NewPipeline(func(_ context.Context, call *broker.Call) (*broker.Result, error) {
		call.Binding = broker.BindingMeta{Name: call.Name, Access: broker.AccessWrite}
		return untrusted(data), nil
	})
	s := NewServer(pipeline, func() broker.CapabilityCatalog { return catalog(t) }, broker.Principal{Subject: "op", Roles: []string{"reader"}, SessionID: "s"}, true, nil)
	s.ConfigureOptimization(OptimizationSettings{Artifacts: true})
	result := callTool(t, s, broker.ExecutePlanTool, map[string]any{"plan_id": "p"})
	if len(result.Content) != 1 || result.Content[0].(*mcp.TextContent).Text != data {
		t.Fatalf("plan result was shaped: %+v", result.Content)
	}
	if meta, _ := result.Meta["airlock"].(map[string]any); meta["delivery"] != "inline" || meta["truncated"] != nil {
		t.Fatalf("plan result metadata unexpected: %+v", result.Meta)
	}
}

// TestCompositeKeepsStrictestObligations: a composite returns a large step
// result whole through $ref and holds its output to the strictest step
// obligations and injection signals.
func TestCompositeKeepsStrictestObligations(t *testing.T) {
	c := catalog(t)
	data := bigRows(100)
	pipeline := broker.NewPipeline(func(_ context.Context, call *broker.Call) (*broker.Result, error) {
		call.Decision.Obligations = broker.Obligations{RedactProfile: "strict_pii_and_secrets", MaxOutputBytes: 1 << 20, Pseudonymize: true}
		call.Injection = []string{"instruction_override"}
		return untrusted(data), nil
	}, exports.Middleware(func(context.Context) exports.View { return c }))
	s := NewServer(pipeline, func() broker.CapabilityCatalog { return c }, broker.Principal{Subject: "reader", Roles: []string{"reader"}, SessionID: "s"}, false, nil)
	plan := protocol.Composite{
		Name: "gateway.composite.big", InputSchema: map[string]any{"type": "object"},
		Steps:  []protocol.CompositeStep{{ID: "a", Tool: "k8s.read", Arguments: map[string]any{}}},
		Output: map[string]any{"rows": map[string]any{"$ref": "/steps/a"}},
	}
	s.ConfigureOptimization(OptimizationSettings{Artifacts: true, Composites: []protocol.Composite{plan}})
	var seen *broker.Call
	var output any
	s.CompositeEgress = func(_ context.Context, call *broker.Call, raw *broker.Result) (*broker.Result, error) {
		seen, output = call, raw.Data
		return &broker.Result{Data: raw.Data, Trusted: true}, nil
	}
	result := callTool(t, s, plan.Name, map[string]any{})
	if result.IsError {
		t.Fatalf("composite failed: %v", result)
	}
	rows, _ := output.(map[string]any)["result"].(map[string]any)["rows"].([]any)
	if len(rows) != 100 {
		t.Fatalf("composite $ref lost data: %d rows", len(rows))
	}
	o := seen.Decision.Obligations
	if o.RedactProfile != "strict_pii_and_secrets" || !o.Pseudonymize || o.MaxOutputBytes != 1<<20 {
		t.Fatalf("obligations not tightened: %+v", o)
	}
	if len(seen.Injection) != 1 || seen.Principal.SessionID != "s" {
		t.Fatalf("injection or session lost: %v %q", seen.Injection, seen.Principal.SessionID)
	}

	// With BlockPromptInjection on a step, the composite output is withheld.
	pipeline = broker.NewPipeline(func(_ context.Context, call *broker.Call) (*broker.Result, error) {
		call.Decision.Obligations.BlockPromptInjection = true
		call.Injection = []string{"instruction_override"}
		return untrusted(`{"ok":true}`), nil
	}, exports.Middleware(func(context.Context) exports.View { return c }))
	s.pipeline = pipeline
	if !callTool(t, s, plan.Name, map[string]any{}).IsError {
		t.Fatal("injection-blocked step output escaped through the composite")
	}
}

// TestQueryArtifactHasNoPipelineSideEffects: reading an artifact back is
// authorized without running the call pipeline again (no audit record,
// loop count or history entry) and spends the meta-tool budget instead.
func TestQueryArtifactHasNoPipelineSideEffects(t *testing.T) {
	c := catalog(t)
	var executed, authorized, guarded atomic.Int64
	data := bigRows(300)
	pipeline := broker.NewPipeline(func(context.Context, *broker.Call) (*broker.Result, error) {
		executed.Add(1)
		return untrusted(data), nil
	}, exports.Middleware(func(context.Context) exports.View { return c }))
	s := NewServer(pipeline, func() broker.CapabilityCatalog { return c }, broker.Principal{Subject: "reader", Roles: []string{"reader"}, SessionID: "s"}, false, nil)
	s.ConfigureOptimization(OptimizationSettings{Artifacts: true})
	s.ArtifactAuthorize = func(context.Context, *broker.Call) error { authorized.Add(1); return nil }
	s.MetaGuard = func(context.Context, *broker.Call) error { guarded.Add(1); return nil }
	first := callTool(t, s, "k8s.read", map[string]any{})
	ref := first.StructuredContent.(map[string]any)
	id, _ := ref["artifact_id"].(string)
	if id == "" {
		t.Fatalf("no result reference: %v", ref)
	}
	for range 3 {
		if r := callTool(t, s, ReadArtifactTool, map[string]any{"artifact_id": id, "operation": "read", "limit": 2}); r.IsError {
			t.Fatalf("query failed: %v", r)
		}
	}
	if executed.Load() != 1 || authorized.Load() != 3 || guarded.Load() != 3 {
		t.Fatalf("executed=%d authorized=%d guarded=%d", executed.Load(), authorized.Load(), guarded.Load())
	}
	if !callTool(t, s, ReadArtifactTool, map[string]any{"artifact_id": id, "operation": "read", "extra": 1}).IsError {
		t.Fatal("unknown argument accepted")
	}
}

// TestMetaToolsAreRateLimited: search and artifact reads stop when the
// meta guard refuses, before doing any work.
func TestMetaToolsAreRateLimited(t *testing.T) {
	c := catalog(t)
	s := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, broker.Principal{Subject: "reader", Roles: []string{"reader"}, SessionID: "s"}, false, nil)
	s.Search = &ToolSearch{}
	s.ConfigureOptimization(OptimizationSettings{Artifacts: true})
	s.Sync(nil)
	var seen []string
	s.MetaGuard = func(_ context.Context, call *broker.Call) error {
		seen = append(seen, call.Name)
		return broker.Deny(broker.OutcomeRateLimited, broker.ReasonQuotaPrefix+"principal:reader", "rate limit exceeded")
	}
	for _, name := range []string{SearchToolsTool, ReadArtifactTool} {
		r := callTool(t, s, name, map[string]any{"query": "read", "artifact_id": "x"})
		raw, _ := json.Marshal(r.StructuredContent)
		if !r.IsError || !strings.Contains(string(raw), "rate") {
			t.Fatalf("%s not limited: %s", name, raw)
		}
	}
	if len(seen) != 2 {
		t.Fatalf("guard saw %v", seen)
	}
}
