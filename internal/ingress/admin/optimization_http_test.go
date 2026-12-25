package admin_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/dataplane/binding"

	"github.com/kochabx/airlock/internal/storage/memstore"
	"github.com/kochabx/airlock/internal/storage/redisstore"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/redis/go-redis/v9"
)

func TestOptimizedDiscoveryActivationOverMCP(t *testing.T) {
	c := catalog(t)
	s := NewServer(echoPipeline(c), func() broker.CapabilityIndex { return c }, broker.Principal{}, false, nil)
	s.Sessions = &memstore.Sessions{}
	s.ConfigureOptimization(OptimizationSettings{CompactDescriptions: true, Artifacts: true})
	s.Search = &ToolSearch{}
	s.Sync(nil)
	handler := HTTP{Agent: Tokens{"token": {Subject: "reader", Roles: []string{"reader"}}}, Server: s.MCP}.Handler()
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
	}, binding.Middleware(func(context.Context) binding.View { return c }))
	s := NewServer(pipeline, func() broker.CapabilityIndex { return c }, broker.Principal{}, false, nil)
	plan := protocol.Composite{
		Name: "gateway.composite.pod_diagnosis", Description: "Fetch pod status, events and logs.",
		InputSchema: map[string]any{"type": "object"},
		Steps: []protocol.CompositeStep{
			{ID: "pod", Tool: "k8s.read"},
			{ID: "events", Tool: "k8s.read", DependsOn: []string{"pod"}},
			{ID: "logs", Tool: "k8s.read", DependsOn: []string{"pod"}},
		},
	}
	s.ConfigureOptimization(OptimizationSettings{Composites: []protocol.Composite{plan}})
	s.Sync(nil)
	client := connect(t, HTTP{Agent: Tokens{"token": {Subject: "reader", Roles: []string{"reader"}}}, Server: s.MCP}.Handler(), "token")
	result, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: plan.Name, Arguments: map[string]any{}})
	if err != nil || result.IsError || downstream.Load() != 3 {
		t.Fatalf("one MCP call should run three reads: result=%v err=%v reads=%d", result, err, downstream.Load())
	}
}

// The Redis case establishes the session on one handler and saves the result
// on another, then reads it back on the first without session affinity.
func TestMCPArtifactSessionsOverHTTP(t *testing.T) {
	for _, backend := range []string{"memory", "redis"} {
		t.Run(backend, func(t *testing.T) {
			var storeA broker.SessionStore = &memstore.Sessions{}
			storeB := storeA
			if backend == "redis" {
				redisServer := miniredis.RunT(t)
				clientA := redis.NewClient(&redis.Options{Addr: redisServer.Addr()})
				clientB := redis.NewClient(&redis.Options{Addr: redisServer.Addr()})
				t.Cleanup(func() { _ = clientA.Close(); _ = clientB.Close() })
				storeA = redisstore.Sessions{Client: clientA, Prefix: "airlock:"}
				storeB = redisstore.Sessions{Client: clientB, Prefix: "airlock:"}
			}
			c := catalog(t)
			newHandler := func(store broker.SessionStore) http.Handler {
				pipeline := broker.NewPipeline(func(context.Context, *broker.Call) (*broker.Result, error) {
					return &broker.Result{
						Text:     `{"items":["` + strings.Repeat("x", 2048) + `","second"],"continue":"cursor","empty":null}`,
						Metadata: map[string]any{"kind": "untrusted_tool_output"},
					}, nil
				}, binding.Middleware(func(context.Context) binding.View { return c }))
				s := NewServer(pipeline, func() broker.CapabilityIndex { return c }, broker.Principal{}, false, nil)
				s.Sessions = store
				s.ConfigureOptimization(OptimizationSettings{Artifacts: true, ArtifactThreshold: 1024})
				s.Sync(nil)
				return HTTP{
					Agent:  Tokens{"alice": {Subject: "alice", Roles: []string{"reader"}}, "bob": {Subject: "bob", Roles: []string{"reader"}}},
					Server: s.MCP, MCPSessions: store,
				}.Handler()
			}
			handlerA := newHandler(storeA)
			handlerB := handlerA
			if backend == "redis" {
				handlerB = newHandler(storeB)
			}
			var issued atomic.Pointer[string]
			var readOnA atomic.Bool
			client := connectMCP(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if id := r.Header.Get(mcpSessionHeader); id != "" {
					issued.Store(&id)
					if readOnA.Load() {
						handlerA.ServeHTTP(w, r)
						return
					}
					handlerB.ServeHTTP(w, r)
					return
				}
				handlerA.ServeHTTP(w, r)
			}), "alice", &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
			if issued.Load() == nil {
				t.Fatal("client did not carry the server-issued MCP session")
			}
			result, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: "k8s.read"})
			if err != nil || result.IsError {
				t.Fatalf("tool response: %v, %v", result, err)
			}
			envelope := result.StructuredContent.(map[string]any)
			id, _ := envelope["artifact_id"].(string)
			meta, _ := result.Meta["airlock"].(map[string]any)
			if meta["delivery"] != "artifact" || id == "" {
				t.Fatalf("missing artifact reference: meta=%v body=%v", result.Meta, envelope)
			}
			if st, _ := envelope["structure"].(map[string]any); st["type"] != "object" || fmt.Sprint(st["arrays"]) != "[map[count:2 pointer:/items]]" {
				t.Fatalf("missing structure in reference: %v", envelope)
			}
			readOnA.Store(true)
			list, err := client.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			var schema map[string]any
			for _, tool := range list.Tools {
				if tool.Name == ReadArtifactTool {
					schema, _ = tool.OutputSchema.(map[string]any)
				}
			}
			if schema == nil {
				t.Fatal("read_artifact did not advertise an output schema")
			}
			resolved, err := ResolveSchema(schema)
			if err != nil {
				t.Fatalf("resolve output schema: %v", err)
			}
			for _, query := range []struct {
				name      string
				args      map[string]any
				wantField string
				want      any
			}{
				{"count", map[string]any{"pointer": "/items", "operation": "count"}, "total", float64(2)},
				{"page", map[string]any{"pointer": "/items", "limit": 1, "operation": "read"}, "next_offset", float64(1)},
				{"field", map[string]any{"pointer": "/continue"}, "data", "cursor"},
				{"null field", map[string]any{"pointer": "/empty", "operation": "read"}, "data", nil},
				{"text page", map[string]any{"pointer": "/items/0", "limit": 100}, "next_offset", float64(100)},
				{"text tail", map[string]any{"pointer": "/items/0", "offset": 2040}, "data", strings.Repeat("x", 8)},
				{"inspect", map[string]any{"operation": "inspect"}, "total", float64(0)},
				{"inspect array", map[string]any{"operation": "inspect", "pointer": "/items"}, "total", float64(2)},
			} {
				query.args["artifact_id"] = id
				got, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: ReadArtifactTool, Arguments: query.args})
				if err != nil || got.IsError {
					t.Fatalf("%s tool response: %v, %v", query.name, got, err)
				}
				// The SDK preserves wire numbers as json.Number. Validate the
				// JSON representation using the schema validator's numeric types.
				raw, err := json.Marshal(got.StructuredContent)
				if err != nil {
					t.Fatal(err)
				}
				var data map[string]any
				if err := json.Unmarshal(raw, &data); err != nil {
					t.Fatal(err)
				}
				if err := resolved.Validate(data); err != nil {
					t.Fatalf("%s result violates advertised schema: %v", query.name, err)
				}
				if value, ok := data[query.wantField]; !ok || value != query.want {
					t.Fatalf("%s result: got %s=%v, want %v", query.name, query.wantField, value, query.want)
				}
			}
			tryDelete := func(token string, want int) {
				req := httptest.NewRequest(http.MethodDelete, "/mcp", nil)
				req.Header.Set("Authorization", "Bearer "+token)
				req.Header.Set(mcpSessionHeader, *issued.Load())
				w := httptest.NewRecorder()
				handlerB.ServeHTTP(w, req)
				if w.Code != want {
					t.Fatalf("DELETE as %s: got %d, want %d", token, w.Code, want)
				}
			}
			tryDelete("bob", http.StatusNotFound)
			tryDelete("alice", http.StatusNoContent)
			tryDelete("alice", http.StatusNotFound)
		})
	}
}
