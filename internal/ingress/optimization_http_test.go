package ingress

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/storage/session"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/redis/go-redis/v9"
)

func TestOptimizedDiscoveryActivationOverMCP(t *testing.T) {
	c := catalog(t)
	s := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, broker.Principal{}, false, nil)
	s.ConfigureOptimization(OptimizationSettings{CompactDescriptions: true, Artifacts: true})
	s.Search = &ToolSearch{}
	s.Sync(nil)
	handler := HTTP{Agent: Tokens{"token": {Subject: "reader"}}, Server: s.MCP}.Handler()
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
	}, exports.Middleware(func(context.Context) exports.View { return c }))
	s := NewServer(pipeline, func() broker.CapabilityCatalog { return c }, broker.Principal{}, false, nil)
	plan := broker.Composite{
		Name: "gateway.composite.pod_diagnosis", Description: "Fetch pod status, events and logs.",
		InputSchema: map[string]any{"type": "object"},
		Steps: []broker.CompositeStep{
			{ID: "pod", Tool: "k8s.read"},
			{ID: "events", Tool: "k8s.read", DependsOn: []string{"pod"}},
			{ID: "logs", Tool: "k8s.read", DependsOn: []string{"pod"}},
		},
	}
	s.ConfigureOptimization(OptimizationSettings{Composites: []broker.Composite{plan}})
	s.Sync(nil)
	client := connect(t, HTTP{Agent: Tokens{"token": {Subject: "reader"}}, Server: s.MCP}.Handler(), "token")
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
			var storeA, storeB broker.SessionStore = &session.Memory{}, nil
			storeB = storeA
			if backend == "redis" {
				redisServer := miniredis.RunT(t)
				clientA := redis.NewClient(&redis.Options{Addr: redisServer.Addr()})
				clientB := redis.NewClient(&redis.Options{Addr: redisServer.Addr()})
				t.Cleanup(func() { _ = clientA.Close(); _ = clientB.Close() })
				storeA = session.Redis{Client: clientA, Prefix: "airlock:"}
				storeB = session.Redis{Client: clientB, Prefix: "airlock:"}
			}
			c := catalog(t)
			newHandler := func(store broker.SessionStore) http.Handler {
				pipeline := broker.NewPipeline(func(context.Context, *broker.Call) (*broker.Result, error) {
					return &broker.Result{Data: map[string]any{
						"kind": "untrusted_tool_output", "data": `{"items":["` + strings.Repeat("x", 2048) + `"]}`,
					}}, nil
				}, exports.Middleware(func(context.Context) exports.View { return c }))
				s := NewServer(pipeline, func() broker.CapabilityCatalog { return c }, broker.Principal{}, false, nil)
				s.Sessions = store
				s.ConfigureOptimization(OptimizationSettings{Artifacts: true, ArtifactThreshold: 1024})
				s.Sync(nil)
				return HTTP{
					Agent:  Tokens{"alice": {Subject: "alice"}, "bob": {Subject: "bob"}},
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
			client := connect(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			}), "alice")
			if issued.Load() == nil {
				t.Fatal("client did not carry the server-issued MCP session")
			}
			result, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: "k8s.read"})
			if err != nil || result.IsError {
				t.Fatalf("tool response: %v, %v", result, err)
			}
			envelope := result.StructuredContent.(map[string]any)
			id, _ := envelope["artifact_id"].(string)
			if envelope["delivery"] != "artifact" || id == "" {
				t.Fatalf("missing artifact reference: %v", envelope)
			}
			readOnA.Store(true)
			result, err = client.CallTool(t.Context(), &mcp.CallToolParams{
				Name: ReadArtifactTool, Arguments: map[string]any{"artifact_id": id, "pointer": "/items", "count_only": true},
			})
			if err != nil || result.IsError || result.StructuredContent.(map[string]any)["total"] != float64(1) {
				t.Fatalf("artifact count: %v, %v", result, err)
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
