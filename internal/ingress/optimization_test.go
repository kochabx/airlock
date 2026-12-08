package ingress

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/storage/session"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/redis/go-redis/v9"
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
	if !ok || envelope["delivery"] != "artifact" {
		t.Fatalf("missing result reference: %v", envelope)
	}
	args, _ := json.Marshal(map[string]any{"artifact_id": id, "operation": "read", "offset": 10, "limit": 2})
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
	page := map[string]any{"items": []any{strings.Repeat("x", 7000)}, "continue": cursor}
	raw, _ := json.Marshal(page)
	result := &broker.Result{
		SanitizedJSON: &broker.SanitizedJSON{Value: page, Encoded: jsontext.Value(raw)},
		Data:          map[string]any{"kind": "untrusted_tool_output", "data": string(raw)},
		JSONBudget:    &broker.InlineBudget{MaxBytes: 16, MaxLines: 1},
	}
	reply := s.shapeResult(t.Context(), request, "k8s.read", result)
	if reply.IsError {
		t.Fatal(reply.Content)
	}
	ref := reply.StructuredContent.(map[string]any)
	if ref["delivery"] != "artifact" || ref["data"] != nil {
		t.Fatalf("invalid result reference: %v", ref)
	}
	request.Params.Arguments, _ = json.Marshal(map[string]any{"artifact_id": ref["artifact_id"], "pointer": "/items", "operation": "count"})
	count := s.queryArtifact(t.Context(), request)
	if count.IsError || count.StructuredContent.(map[string]any)["total"] != 1 {
		t.Fatalf("invalid count: %v", count)
	}
	request.Params.Arguments, _ = json.Marshal(map[string]any{"artifact_id": ref["artifact_id"], "pointer": "/continue"})
	next := s.queryArtifact(t.Context(), request)
	if next.IsError || next.StructuredContent.(map[string]any)["data"] != cursor {
		t.Fatalf("invalid cursor: %v", next)
	}
	for _, invalid := range []map[string]any{
		{"operation": "preview"},
		{"operation": ""},
		{"operation": nil},
		{"count_only": true},
	} {
		invalid["artifact_id"] = ref["artifact_id"]
		request.Params.Arguments, _ = json.Marshal(invalid)
		if got := s.queryArtifact(t.Context(), request); !got.IsError {
			t.Fatalf("invalid arguments accepted: %s", request.Params.Arguments)
		}
	}

	s.ConfigureOptimization(OptimizationSettings{})
	result.JSONBudget.MaxBytes = len(raw)
	inline := s.shapeResult(t.Context(), request, "k8s.read", result)
	var envelope map[string]any
	if inline.IsError || json.Unmarshal([]byte(inline.Content[0].(*mcp.TextContent).Text), &envelope) != nil {
		t.Fatalf("expected a JSON response: %v", inline.Content)
	}
	if envelope["delivery"] != "inline" || envelope["data"].(map[string]any)["continue"] != cursor {
		t.Fatal("expected the complete inline page")
	}
	structured := inline.StructuredContent.(map[string]any)
	if value, ok := structured["data"].(map[string]any); !ok || value["continue"] != cursor {
		t.Fatal("expected a native JSON object in structured content")
	}
	result.JSONBudget.MaxBytes--
	if !s.shapeResult(t.Context(), request, "k8s.read", result).IsError {
		t.Fatal("oversized JSON succeeded with storage disabled")
	}
}

func TestArtifactReadBudgetIncludesMetadata(t *testing.T) {
	response := map[string]any{"data": "", "offset": 0, "total": 1}
	empty, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	response["data"] = strings.Repeat("x", queryBudgetBytes-len(empty))
	if result := artifactReadResult(response); result.IsError {
		t.Fatal("response at the exact budget was rejected")
	}
	response["data"] = response["data"].(string) + "x"
	if result := artifactReadResult(response); !result.IsError {
		t.Fatal("response exceeding the budget by one byte was accepted")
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
	rows := make([]any, 40)
	for i := range rows {
		rows[i] = i
	}
	id, failure := a.saveArtifact(t.Context(), p, "k8s.read", []byte("{}"), rows)
	if failure != nil {
		t.Fatal(failure)
	}
	raw, _ := json.Marshal(map[string]any{"artifact_id": id, "operation": "read", "offset": 32, "limit": 1})
	request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: ReadArtifactTool, Arguments: raw}}
	if result := b.queryArtifact(t.Context(), request); result.IsError || fmt.Sprint(result.StructuredContent.(map[string]any)["data"]) != "[32]" {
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

func TestIndexedArtifactPaging(t *testing.T) {
	c := catalog(t)
	principal := broker.Principal{Subject: "reader", SessionID: "stable"}
	s := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, principal, false, nil)
	rows := make([]any, 40)
	for i := range rows {
		rows[i] = map[string]any{"id": i, "text": strings.Repeat("x", 2000)}
	}
	rows[39] = map[string]any{"id": 39, "text": strings.Repeat("x", 7000)}
	id, failure := s.saveArtifact(t.Context(), principal, "k8s.read", []byte("{}"), map[string]any{"a/b": rows})
	if failure != nil {
		t.Fatal(failure)
	}
	query := func(offset int, path string, count bool) *mcp.CallToolResult {
		input := map[string]any{"artifact_id": id, "pointer": path, "offset": offset, "operation": "read"}
		if count {
			input["operation"] = "count"
		}
		args, _ := json.Marshal(input)
		return s.queryArtifact(t.Context(), &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: ReadArtifactTool, Arguments: args}})
	}
	index, base, err := loadArtifactMetadata(t.Context(), s.sessions(), id, artifactOwner(principal))
	if err != nil || base == 0 || index.Arrays["/a~1b"].Count != 40 {
		t.Fatalf("index = %v, %d, %v", index, base, err)
	}
	count := query(0, "/a~1b", true)
	if count.IsError || count.StructuredContent.(map[string]any)["total"] != 40 {
		t.Fatal(count.Content)
	}
	for offset := 0; offset < 39; {
		page := query(offset, "/a~1b", false)
		if page.IsError {
			t.Fatalf("offset %d: %v", offset, page.Content)
		}
		out := page.StructuredContent.(map[string]any)
		for _, row := range out["data"].([]any) {
			got := row.(map[string]any)["id"]
			if fmt.Sprint(got) != fmt.Sprint(offset) {
				t.Fatalf("row = %v, want %d", got, offset)
			}
			offset++
		}
		if out["next_offset"] != offset {
			t.Fatalf("cursor = %v, want %d", out["next_offset"], offset)
		}
	}
	if page := query(39, "/a~1b", false); !page.IsError {
		t.Fatal("oversized item accepted")
	}
	if field := query(0, "/a~1b/39/id", false); field.IsError {
		t.Fatal(field.Content)
	}
	if last := query(40, "/a~1b", false); last.IsError || last.StructuredContent.(map[string]any)["next_offset"] != nil {
		t.Fatal(last.Content)
	}
}

func BenchmarkArtifactDelivery(b *testing.B) {
	c := catalog(b)
	p := broker.Principal{Subject: "reader", SessionID: "stable"}
	s := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, p, false, nil)
	s.ConfigureOptimization(OptimizationSettings{Artifacts: true})
	rows := make([]any, 1024)
	for i := range rows {
		rows[i] = strings.Repeat("x", 512)
	}
	data := map[string]any{"items": rows}
	raw, err := json.Marshal(data)
	if err != nil {
		b.Fatal(err)
	}
	request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "k8s.read", Arguments: []byte("{}")}}
	result := &broker.Result{Data: map[string]any{"kind": "untrusted_tool_output", "data": string(raw)}, SanitizedJSON: &broker.SanitizedJSON{Encoded: jsontext.Value(raw), Value: data}}
	b.Run("reference", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if s.shapeResult(b.Context(), request, "k8s.read", result).IsError {
				b.Fatal("shape failed")
			}
		}
	})
	owner := artifactOwner(p)
	legacy, err := json.Marshal(artifact{Owner: owner, Version: s.artifactVersion(), Tool: "k8s.read", Data: data, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		b.Fatal(err)
	}
	if err := s.sessions().SaveArtifact(b.Context(), "legacy", owner, legacy); err != nil {
		b.Fatal(err)
	}
	indexed, failure := s.saveArtifact(b.Context(), p, "k8s.read", []byte("{}"), result.SanitizedJSON.Encoded)
	if failure != nil {
		b.Fatal(failure)
	}
	for _, format := range []struct{ name, id string }{{"legacy", "legacy"}, {"indexed", indexed}} {
		for _, operation := range []string{"first_page", "five_pages", "count"} {
			b.Run(format.name+"/"+operation, func(b *testing.B) {
				b.ReportAllocs()
				pages := 1
				if operation == "five_pages" {
					pages = 5
				}
				for b.Loop() {
					offset := 0
					for range pages {
						input := map[string]any{"artifact_id": format.id, "pointer": "/items", "offset": offset, "operation": "read"}
						if operation == "count" {
							input["operation"] = "count"
						}
						args, _ := json.Marshal(input)
						query := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: ReadArtifactTool, Arguments: args}}
						page := s.queryArtifact(b.Context(), query)
						if page.IsError {
							b.Fatal(page.Content)
						}
						offset, _ = page.StructuredContent.(map[string]any)["next_offset"].(int)
					}
				}
			})
		}
	}
}

func TestArtifactArrayPageExactBudget(t *testing.T) {
	base, err := json.Marshal(map[string]any{"data": []any{""}, "offset": 0, "total": 1})
	if err != nil {
		t.Fatal(err)
	}
	value := strings.Repeat("x", queryBudgetBytes-len(base))
	page := artifactArrayResult([]any{value}, 1, 0, "")
	if page.IsError || len(page.Content[0].(*mcp.TextContent).Text) != queryBudgetBytes {
		t.Fatal("final page at exact budget failed")
	}
	if _, ok := page.StructuredContent.(map[string]any)["next_offset"]; ok {
		t.Fatal("final page has a continuation")
	}
}

func TestConfiguredResponseBudget(t *testing.T) {
	c := catalog(t)
	principal := broker.Principal{Subject: "reader", SessionID: "stable"}
	s := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, principal, false, nil)
	request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "k8s.read", Arguments: []byte("{}")}}
	result := &broker.Result{Data: map[string]any{
		"kind": "untrusted_tool_output", "data": strings.Repeat("x", 1024),
	}}
	if got := s.shapeResult(t.Context(), request, "k8s.read", result); got.IsError {
		t.Fatalf("default budget rejected result: %v", got)
	}

	s.ConfigureOptimization(OptimizationSettings{MaxResponseBytes: 1024})
	if got := s.shapeResult(t.Context(), request, "k8s.read", result); !got.IsError {
		t.Fatal("inline response exceeded configured envelope budget")
	}

	s.ConfigureOptimization(OptimizationSettings{Artifacts: true, MaxResponseBytes: 1024})
	got := s.shapeResult(t.Context(), request, "k8s.read", result)
	if got.IsError || got.StructuredContent.(map[string]any)["delivery"] != "artifact" {
		t.Fatalf("expected an artifact reference within the response budget: %v", got)
	}
	result.Data.(map[string]any)["metadata"] = strings.Repeat("m", 1024)
	if got := s.shapeResult(t.Context(), request, "k8s.read", result); !got.IsError {
		t.Fatal("artifact reference exceeded configured envelope budget")
	}
}

func TestArtifactDeliveryErrorsGuideRecovery(t *testing.T) {
	c := catalog(t)
	for _, tc := range []struct {
		code      string
		sessionID string
		dataBytes int
		retryable bool
	}{
		{code: "artifact_session_required", dataBytes: 2048},
		{code: "artifact_too_large", sessionID: "stable", dataBytes: broker.MaxArtifactBytes},
		{code: "artifact_store_unavailable", sessionID: "stable", dataBytes: 2048, retryable: true},
	} {
		t.Run(tc.code, func(t *testing.T) {
			s := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, broker.Principal{
				Subject: "reader", SessionID: tc.sessionID,
			}, false, nil)
			s.Sessions = noSessions{}
			s.ConfigureOptimization(OptimizationSettings{Artifacts: true, ArtifactThreshold: 1024})
			request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "k8s.read", Arguments: []byte("{}")}}
			result := s.shapeResult(t.Context(), request, "k8s.read", &broker.Result{Data: map[string]any{
				"kind": "untrusted_tool_output", "data": strings.Repeat("x", tc.dataBytes),
			}})
			data, ok := result.StructuredContent.(map[string]any)
			if !result.IsError || !ok || data["error"] != tc.code || data["retryable"] != tc.retryable {
				t.Fatalf("unexpected result: %+v", result)
			}
			hint, _ := data["hint"].(string)
			if hint == "" || !strings.Contains(result.Content[0].(*mcp.TextContent).Text, hint) {
				t.Fatalf("missing hint in text fallback: %+v", result)
			}
		})
	}
}
