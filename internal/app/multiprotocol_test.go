package app

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/a2a"
	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestMultiprotocolDisabledReturns404(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	gw, _, _ := start(t, path)
	h := httpserver.Server{Data: httpserver.DataPlaneConfig{
		Agent:  httpserver.Tokens{"tok": {Subject: "alice", Roles: []string{"sre"}}},
		Server: gw.Server(nil).MCP,
	}}
	srv := httptest.NewServer(h.Handler())
	defer srv.Close()

	for _, ep := range []string{"/.well-known/agent-card.json", "/v1/models"} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+ep, nil)
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 when disabled for %s, got %d", ep, resp.StatusCode)
		}
	}
}

func TestMultiprotocolA2AAndLLMEndToEnd(t *testing.T) {
	// Mock downstream A2A agent.
	a2aDown := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/agent-card.json":
			_ = json.MarshalWrite(w, a2a.AgentCard{
				Name: "ops-agent", SupportedInterfaces: []a2a.AgentInterface{{URL: "http://" + r.Host + "/rpc", ProtocolBinding: "JSONRPC", ProtocolVersion: a2a.ProtocolVersion}},
				Skills: []a2a.Skill{{ID: "diagnose", Name: "Diagnose"}},
			})
		case "/rpc":
			var req a2a.RPCRequest
			_ = json.UnmarshalRead(r.Body, &req)
			_ = json.MarshalWrite(w, a2a.RPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{"task": a2a.Task{
					ID: "task-1", ContextID: "context-1",
					Status: a2a.TaskStatus{State: "TASK_STATE_COMPLETED"},
					Artifacts: []a2a.Artifact{{
						Name: "result", ArtifactID: "a-1",
						Parts: []a2a.Part{{Text: "token=ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ01234KGnwg"}},
					}},
				}},
			})
		}
	}))
	defer a2aDown.Close()

	// Mock downstream LLM providers (public OpenAI & internal OpenAI-compat).
	pubLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("public provider should have been blocked by OPA for P0 data")
	}))
	defer pubLLM.Close()

	intLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.UnmarshalRead(r.Body, &req)
		if stream, _ := req["stream"].(bool); stream {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"key ghp_ABCDEFGHIJ\"}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"KLMNOPQRSTUVWXYZ01234KGnwg \"}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\""+strings.Repeat("x ", 150)+"\"}}],\"usage\":{\"total_tokens\":20}}\n\n")
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}
		_ = json.MarshalWrite(w, map[string]any{
			"id":      "cmpl-1",
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": "ok"}}},
			"usage":   map[string]any{"total_tokens": 12},
		})
	}))
	defer intLLM.Close()

	// Minimal MCP upstream for Gateway initialization.
	mcpSrv := mcp.NewServer(&mcp.Implementation{Name: "noop", Version: "1.0"}, nil)
	mcp.AddTool(mcpSrv, &mcp.Tool{Name: "ping", Description: "ping"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "pong"}}}, nil, nil
	})
	mcpHTTP := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpSrv }, &mcp.StreamableHTTPOptions{Stateless: true}))
	defer mcpHTTP.Close()

	t.Setenv("TEST_LLM_INT_KEY", "sk-internal-secret")
	dir := t.TempDir()
	cfgYAML := fmt.Sprintf(`
environment: prod
listen: 127.0.0.1:18080
audit:
  file: %s
storage:
  path: %s
secrets:
  env:
    llm_int: TEST_LLM_INT_KEY
upstreams:
  noop:
    transport: http
    endpoint: %s/mcp
tools:
  - name: noop.ping
    description: ping
    upstream: noop
    tool: ping
    access: read
    inputSchema:
      type: object
      additionalProperties: false
roles:
  sre:
    enabled: true
    permissions: [{kind: a2a, match: [ops]}, {kind: llm, match: [smart]}]
a2a:
  maxHops: 3
  agents:
    ops:
      endpoint: %s
      access: read
llm:
  defaultRedactProfile: strict
  providers:
    pub:
      kind: openai
      baseUrl: %s
      sensitivity: public
    internal:
      kind: openai_compat
      baseUrl: %s
      secretRef: env:llm_int
      sensitivity: internal
  routes:
    smart:
      targets:
        - provider: pub
          model: gpt-4o
          priority: 1
        - provider: internal
          model: llama-70b
          priority: 2
`, filepath.Join(dir, "audit.jsonl"), filepath.Join(dir, "airlock.db"), mcpHTTP.URL, a2aDown.URL, pubLLM.URL, intLLM.URL)

	path := filepath.Join(dir, "airlock.yaml")
	if err := os.WriteFile(path, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := controlplane.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(context.Background(), cfg, audit.Sinks{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	protos, err := gw.startProtocols(protocolEnv{
		ctx: context.Background(), sink: gw.Audit, logger: slog.New(slog.DiscardHandler),
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	a2aGW, llmProxy := protos.a2a, protos.llm
	a2aGW.CheckCards(context.Background())

	tok := "alice-test-token"
	h := httpserver.Server{Data: httpserver.DataPlaneConfig{
		Agent:  httpserver.Tokens{tok: {Subject: "alice", Agent: "alice-agent", Roles: []string{"sre"}, Environment: "prod"}},
		Server: gw.Server(nil).MCP,
		A2A:    a2aGW,
		LLM:    llmProxy,
	}}
	srv := httptest.NewServer(h.Handler())
	defer srv.Close()

	// 1. A2A card & task with DLP redaction.
	cardReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/.well-known/agent-card.json", nil)
	cardReq.Header.Set("Authorization", "Bearer "+tok)
	cardResp, err := srv.Client().Do(cardReq)
	if err != nil || cardResp.StatusCode != http.StatusOK {
		t.Fatalf("card failed: %v %v", cardResp, err)
	}
	_ = cardResp.Body.Close()

	a2aReqBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "SendMessage",
		"params": map[string]any{"message": a2a.Message{MessageID: "m-1", Role: "ROLE_USER", Parts: []a2a.Part{{Text: "hello"}}}},
	})
	a2aReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/a2a", bytes.NewReader(a2aReqBody))
	a2aReq.Header.Set(a2a.HeaderVersion, a2a.ProtocolVersion)
	a2aReq.Header.Set("Authorization", "Bearer "+tok)
	a2aResp, err := srv.Client().Do(a2aReq)
	if err != nil {
		t.Fatal(err)
	}
	rawA2A, _ := io.ReadAll(a2aResp.Body)
	_ = a2aResp.Body.Close()
	if a2aResp.StatusCode != http.StatusOK || strings.Contains(string(rawA2A), "ghp_ABCDEFGHIJ") {
		t.Fatalf("a2a task unexpected %d: %s", a2aResp.StatusCode, string(rawA2A))
	}

	// 2. LLM streaming with P0 sensitivity skips public provider via OPA and redacts cross-frame secret.
	llmReqBody, _ := json.Marshal(map[string]any{
		"model":    "smart",
		"stream":   true,
		"messages": []any{map[string]any{"role": "user", "content": "hi"}},
	})
	llmReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", bytes.NewReader(llmReqBody))
	llmReq.Header.Set("Authorization", "Bearer "+tok)
	llmReq.Header.Set("X-Airlock-Data-Sensitivity", "P0")
	llmResp, err := srv.Client().Do(llmReq)
	if err != nil {
		t.Fatal(err)
	}
	rawLLM, _ := io.ReadAll(llmResp.Body)
	_ = llmResp.Body.Close()
	if llmResp.StatusCode != http.StatusOK || strings.Contains(string(rawLLM), "ghp_ABCDEFGHIJ") {
		t.Fatalf("llm stream unexpected %d: %s", llmResp.StatusCode, string(rawLLM))
	}
}
