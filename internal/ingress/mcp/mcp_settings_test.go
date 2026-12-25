package mcp

import (
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	bindpkg "github.com/kochabx/airlock/internal/dataplane/binding"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func listedNames(t *testing.T, s *Server, token string, tokens httpserver.Tokens) []string {
	t.Helper()
	client := connect(t, httpserver.Server{Data: httpserver.DataPlaneConfig{Agent: tokens, Server: s.MCP}}.Handler(), token)
	list, err := client.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := toolNames(list.Tools)
	slices.Sort(names)
	return names
}

// TestFullDiscoveryListsEveryVisibleTool: without search every tool the
// caller may use is listed directly, with no search meta tools.
func TestFullDiscoveryListsEveryVisibleTool(t *testing.T) {
	c := catalog(t)
	s := NewServer(echoPipeline(c), func() broker.CapabilityIndex { return c }, broker.Principal{}, false, nil)
	tokens := httpserver.Tokens{"dev": {Subject: "dev", Roles: []string{"reader"}}, "sre": {Subject: "oncall", Roles: []string{"sre"}}}
	if got := listedNames(t, s, "sre", tokens); !slices.Equal(got, []string{"k8s.admin", "k8s.read"}) {
		t.Fatalf("sre listed %v", got)
	}
	if got := listedNames(t, s, "dev", tokens); !slices.Equal(got, []string{"k8s.read"}) {
		t.Fatalf("dev listed %v", got)
	}
}

func TestCompactDescriptionsIsItsOwnSwitch(t *testing.T) {
	long := strings.Repeat("d", 600)
	c, err := bindpkg.Compile(bindpkg.Spec{Upstreams: map[string]bool{"k8s": true}, Tools: []bindpkg.Tool{{
		Name: "k8s.read", Description: long, Upstream: "k8s", Tool: "read", Access: "read",
		InputSchema: map[string]any{"type": "object", "examples": []any{"x"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, compact := range []bool{false, true} {
		s := NewServer(echoPipeline(c), func() broker.CapabilityIndex { return c }, broker.Principal{}, false, nil)
		s.ConfigureOptimization(OptimizationSettings{CompactDescriptions: compact})
		s.Sync(nil)
		tool := s.listing.Load().tools[0]
		_, hasExamples := tool.InputSchema.(map[string]any)["examples"]
		if shortened := len([]rune(tool.Description)) < len(long); shortened != compact || hasExamples == compact {
			t.Fatalf("compact=%v: description %d runes, examples kept %v", compact, len([]rune(tool.Description)), hasExamples)
		}
	}
}

func bigResult(t *testing.T, bytes int) *broker.Result {
	t.Helper()
	raw, err := json.Marshal(strings.Repeat("x", bytes))
	if err != nil {
		t.Fatal(err)
	}
	return &broker.Result{
		Text:     string(raw),
		Metadata: map[string]any{"kind": "untrusted_tool_output"},
	}
}

// TestLargeResultModes: inline mode returns big results unchanged and has
// no read_artifact tool; artifact mode spills above the configured threshold.
func TestLargeResultModes(t *testing.T) {
	c := catalog(t)
	request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "k8s.read", Arguments: []byte("{}")}}
	spilled := func(r *mcp.CallToolResult) bool {
		meta, _ := r.Meta["airlock"].(map[string]any)
		return meta["delivery"] == "artifact"
	}

	inline := NewServer(echoPipeline(c), func() broker.CapabilityIndex { return c }, broker.Principal{Subject: "reader", Roles: []string{"reader"}, SessionID: "s"}, false, nil)
	if slices.Contains(toolNames(inline.listing.Load().tools), ReadArtifactTool) {
		t.Fatal("read_artifact registered in inline mode")
	}
	if r := inline.shapeResult(t.Context(), request, "k8s.read", bigResult(t, 64<<10)); spilled(r) {
		t.Fatal("inline mode replaced a large result")
	}

	artifact := NewServer(echoPipeline(c), func() broker.CapabilityIndex { return c }, broker.Principal{Subject: "reader", Roles: []string{"reader"}, SessionID: "s"}, false, nil)
	artifact.ConfigureOptimization(OptimizationSettings{Artifacts: true, ArtifactThreshold: 2048, CompactDescriptions: true})
	artifact.Sync(nil)
	if !slices.Contains(toolNames(artifact.listing.Load().tools), ReadArtifactTool) {
		t.Fatal("read_artifact missing in artifact mode")
	}
	for _, s := range []*Server{inline, artifact} {
		artifactMode := s == artifact
		for _, tool := range s.listing.Load().tools {
			if tool.Name == ReadArtifactTool &&
				(!strings.Contains(tool.Description, "structure") ||
					strings.Contains(tool.Description, "/items") ||
					!strings.Contains(tool.Description, "{data, total, offset, next_offset?}")) {
				t.Fatalf("read_artifact should point to the returned structure and envelope: %q", tool.Description)
			}
			// Business tools stay clean so searching for read_artifact
			// does not recall them.
			if tool.Name != ReadArtifactTool && strings.Contains(tool.Description, ReadArtifactTool) {
				t.Fatalf("artifact mode %t: %s mentions read_artifact: %q", artifactMode, tool.Name, tool.Description)
			}
		}
		hits := s.indexedSearch(t.Context(), s.fallback, "k8s.read", 1)
		if len(hits) != 1 || strings.Contains(hits[0].Description, ReadArtifactTool) {
			t.Fatalf("artifact mode %t: search hit carries delivery guidance: %+v", artifactMode, hits)
		}
		if hits := s.indexedSearch(t.Context(), s.fallback, "artifact", 5); len(hits) != 0 {
			t.Fatalf("artifact mode %t: searching artifact recalled %+v", artifactMode, hits)
		}
		client := connect(t, httpserver.Server{Data: httpserver.DataPlaneConfig{
			Agent:  httpserver.Tokens{"t": {Subject: "reader", Roles: []string{"reader"}}},
			Server: s.MCP,
		}}.Handler(), "t")
		if got := strings.Contains(client.InitializeResult().Instructions, ReadArtifactTool); got != artifactMode {
			t.Fatalf("artifact mode %t: server instructions %q", artifactMode, client.InitializeResult().Instructions)
		}
		if artifactMode && !strings.Contains(client.InitializeResult().Instructions, "{data, total, offset, next_offset?}") {
			t.Fatalf("server instructions lack read envelope shape: %q", client.InitializeResult().Instructions)
		}
	}
	if r := artifact.shapeResult(t.Context(), request, "k8s.read", bigResult(t, 1500)); spilled(r) {
		t.Fatal("result under the threshold spilled")
	}
	r := artifact.shapeResult(t.Context(), request, "k8s.read", bigResult(t, 3000))
	if !spilled(r) {
		t.Fatal("result over the configured threshold not spilled")
	}
	ref := r.StructuredContent.(map[string]any)
	if step, _ := ref["next_step"].(string); !strings.Contains(step, ReadArtifactTool) || !strings.Contains(step, "{data, total, offset, next_offset?}") {
		t.Fatalf("artifact reference lacks a next step with read envelope shape: %v", ref)
	}
	if st, ok := ref["structure"].(artifactStructure); !ok || st.Type != "string" || st.Total != 3002 {
		t.Fatalf("artifact reference lacks the text length: %v", ref["structure"])
	}
}
