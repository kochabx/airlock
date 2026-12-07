package ingress

import (
	"context"
	"encoding/json/v2"
	"github.com/alicebob/miniredis/v2"
	"github.com/kochabx/airlock/internal/storage/session"
	"github.com/redis/go-redis/v9"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestCompositeParallelAndFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := catalog(t)
		started := make(chan string, 2)
		release := make(chan struct{})
		terminal := func(_ context.Context, call *broker.Call) (*broker.Result, error) {
			started <- call.Name
			<-release
			return &broker.Result{Data: map[string]any{"ok": true}, Trusted: true}, nil
		}
		pipeline := broker.NewPipeline(terminal, exports.Middleware(func(context.Context) exports.View { return c }))
		s := NewServer(pipeline, func() broker.CapabilityCatalog { return c }, broker.Principal{Subject: "reader"}, false, nil)
		plan := broker.Composite{Name: "gateway.composite.test", InputSchema: map[string]any{"type": "object"}, Steps: []broker.CompositeStep{{ID: "a", Tool: "k8s.read"}, {ID: "b", Tool: "k8s.read"}}}
		s.ConfigureOptimization(OptimizationSettings{Composites: []broker.Composite{plan}})
		request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: plan.Name, Arguments: []byte("{}")}}
		done := make(chan *mcp.CallToolResult, 1)
		go func() { done <- s.executeComposite(t.Context(), request, plan) }()
		synctest.Wait()
		if len(started) != 2 {
			t.Fatalf("independent steps not parallel: %d", len(started))
		}
		close(release)
		result := <-done
		if result.IsError {
			t.Fatalf("composite failed: %v", result)
		}
		plan.Steps[1].Tool = "k8s.admin"
		if !s.executeComposite(t.Context(), request, plan).IsError {
			t.Fatal("unauthorized child accepted")
		}
	})
}

func TestArtifactRoundTripAndScope(t *testing.T) {
	c := catalog(t)
	s := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, broker.Principal{Subject: "reader", SessionID: "stable"}, false, nil)
	s.ConfigureOptimization(OptimizationSettings{Artifacts: true})
	rows := []any{}
	for range 100 {
		rows = append(rows, map[string]any{"message": strings.Repeat("x", 100)})
	}
	raw, _ := json.Marshal(rows)
	request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "k8s.read", Arguments: []byte("{}")}}
	result := s.shapeResult(t.Context(), request, "k8s.read", &broker.Result{Data: map[string]any{"kind": "untrusted_tool_output", "data": string(raw)}})
	envelope := result.StructuredContent.(map[string]any)
	id, ok := envelope["artifact_id"].(string)
	if !ok || envelope["delivery"] != "reference" {
		t.Fatalf("missing result reference: %v", envelope)
	}
	args, _ := json.Marshal(map[string]any{"artifact_id": id, "offset": 10, "limit": 2})
	request.Params.Arguments = args
	page := s.queryArtifact(t.Context(), request)
	if page.IsError {
		t.Fatalf("query failed: %v", page)
	}
	data := page.StructuredContent.(map[string]any)["data"].([]any)
	if len(data) != 2 {
		t.Fatalf("page length %d", len(data))
	}
	s.fallback.Subject = "other"
	if !s.queryArtifact(t.Context(), request).IsError {
		t.Fatal("artifact crossed caller")
	}
}

func TestCompleteJSONDelivery(t *testing.T) {
	c := catalog(t)
	s := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, broker.Principal{Subject: "reader", SessionID: "stable"}, false, nil)
	s.ConfigureOptimization(OptimizationSettings{Artifacts: true})
	request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "k8s.read", Arguments: []byte("{}")}}
	cursor := strings.Repeat("翻页", 150)
	raw, _ := json.Marshal(map[string]any{"items": []string{strings.Repeat("x", 7000)}, "continue": cursor})
	result := &broker.Result{
		Data:       map[string]any{"kind": "untrusted_tool_output", "data": string(raw)},
		JSONBudget: &broker.InlineBudget{MaxBytes: 1024, MaxLines: 1},
	}
	reply := s.shapeResult(t.Context(), request, "k8s.read", result)
	if reply.IsError {
		t.Fatal(reply.Content)
	}
	ref := reply.StructuredContent.(map[string]any)
	if ref["delivery"] != "reference" || ref["data"] != nil {
		t.Fatalf("invalid result reference: %v", ref)
	}
	request.Params.Arguments, _ = json.Marshal(map[string]any{"artifact_id": ref["artifact_id"], "pointer": "/items", "count_only": true})
	count := s.queryArtifact(t.Context(), request)
	if count.IsError || count.StructuredContent.(map[string]any)["total"] != 1 {
		t.Fatalf("invalid count: %v", count)
	}
	request.Params.Arguments, _ = json.Marshal(map[string]any{"artifact_id": ref["artifact_id"], "pointer": "/continue"})
	next := s.queryArtifact(t.Context(), request)
	if next.IsError || next.StructuredContent.(map[string]any)["data"] != cursor {
		t.Fatalf("invalid cursor: %v", next)
	}

	s.ConfigureOptimization(OptimizationSettings{})
	result.JSONBudget.MaxBytes = len(raw)
	inline := s.shapeResult(t.Context(), request, "k8s.read", result)
	envelope := inline.StructuredContent.(map[string]any)
	if inline.IsError || envelope["delivery"] != "inline" || envelope["data"].(map[string]any)["continue"] != cursor {
		t.Fatal("expected the complete inline page")
	}
	result.JSONBudget.MaxBytes--
	if !s.shapeResult(t.Context(), request, "k8s.read", result).IsError {
		t.Fatal("oversized JSON succeeded with storage disabled")
	}
}

func TestCompositeStepFailureSkipsDependent(t *testing.T) {
	c := catalog(t)
	called := 0
	pipeline := broker.NewPipeline(func(context.Context, *broker.Call) (*broker.Result, error) {
		called++
		return nil, broker.Deny(broker.OutcomeDownstreamError, "test_failure", "safe failure")
	}, exports.Middleware(func(context.Context) exports.View { return c }))
	s := NewServer(pipeline, func() broker.CapabilityCatalog { return c }, broker.Principal{Subject: "reader"}, false, nil)
	plan := broker.Composite{Name: "gateway.composite.failure", InputSchema: map[string]any{"type": "object"}, Steps: []broker.CompositeStep{
		{ID: "a", Tool: "k8s.read", Arguments: map[string]any{}},
		{ID: "b", Tool: "k8s.read", DependsOn: []string{"a"}, Arguments: map[string]any{}},
	}}
	s.ConfigureOptimization(OptimizationSettings{Composites: []broker.Composite{plan}})
	request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: plan.Name, Arguments: []byte("{}")}}
	result := s.executeComposite(t.Context(), request, plan)
	if !result.IsError || called != 1 {
		t.Fatalf("failed child did not stop DAG: calls=%d result=%v", called, result)
	}
}

func TestArtifactRedisSharingExpiryAndReauthorization(t *testing.T) {
	redisServer := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: redisServer.Addr()})
	defer client.Close()
	c := catalog(t)
	p := broker.Principal{Subject: "reader", SessionID: "session"}
	makeServer := func() *Server {
		s := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, p, false, nil)
		s.Sessions = session.Redis{Client: client}
		return s
	}
	a, b := makeServer(), makeServer()
	id, ok := a.saveArtifact(t.Context(), p, "k8s.read", []byte("{}"), []any{"one", "two"})
	if !ok {
		t.Fatal("Redis artifact save failed")
	}
	raw, _ := json.Marshal(map[string]any{"artifact_id": id, "limit": 1})
	request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: ReadArtifactTool, Arguments: raw}}
	if result := b.queryArtifact(t.Context(), request); result.IsError {
		t.Fatalf("cross-replica query failed: %v", result)
	}
	b.ArtifactAuthorize = func(context.Context, *broker.Call) error {
		return broker.Deny(broker.OutcomeRejected, "test", "access revoked")
	}
	if !b.queryArtifact(t.Context(), request).IsError {
		t.Fatal("reauthorization denial ignored")
	}
	b.ArtifactAuthorize = nil
	redisServer.FastForward(6 * time.Minute)
	if !b.queryArtifact(t.Context(), request).IsError {
		t.Fatal("expired artifact returned")
	}
}
