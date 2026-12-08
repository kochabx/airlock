package ingress

import (
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func listedNames(t *testing.T, s *Server, token string, tokens Tokens) []string {
	t.Helper()
	client := connect(t, HTTP{Agent: tokens, Server: s.MCP}.Handler(), token)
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
	s := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, broker.Principal{}, false, nil)
	tokens := Tokens{"dev": {Subject: "dev"}, "sre": {Subject: "oncall", Roles: []string{"sre"}}}
	if got := listedNames(t, s, "sre", tokens); !slices.Equal(got, []string{"k8s.admin", "k8s.read"}) {
		t.Fatalf("sre listed %v", got)
	}
	if got := listedNames(t, s, "dev", tokens); !slices.Equal(got, []string{"k8s.read"}) {
		t.Fatalf("dev listed %v", got)
	}
}

func TestCompactDescriptionsIsItsOwnSwitch(t *testing.T) {
	long := strings.Repeat("d", 600)
	c, err := exports.Compile(exports.Spec{Upstreams: map[string]bool{"k8s": true}, Tools: []exports.Tool{{
		Name: "k8s.read", Description: long, Upstream: "k8s", Tool: "read", Access: "read",
		InputSchema: map[string]any{"type": "object", "examples": []any{"x"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, compact := range []bool{false, true} {
		s := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, broker.Principal{}, false, nil)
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
	return &broker.Result{Data: map[string]any{"kind": "untrusted_tool_output", "data": string(raw)}}
}

// TestLargeResultModes: inline mode returns big results unchanged and has
// no read_artifact tool; artifact mode spills above the configured threshold.
func TestLargeResultModes(t *testing.T) {
	c := catalog(t)
	request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "k8s.read", Arguments: []byte("{}")}}
	spilled := func(r *mcp.CallToolResult) bool {
		return r.StructuredContent.(map[string]any)["delivery"] == "artifact"
	}

	inline := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, broker.Principal{Subject: "reader", SessionID: "s"}, false, nil)
	if slices.Contains(toolNames(inline.listing.Load().tools), ReadArtifactTool) {
		t.Fatal("read_artifact registered in inline mode")
	}
	if r := inline.shapeResult(t.Context(), request, "k8s.read", bigResult(t, 64<<10)); spilled(r) {
		t.Fatal("inline mode replaced a large result")
	}

	artifact := NewServer(echoPipeline(c), func() broker.CapabilityCatalog { return c }, broker.Principal{Subject: "reader", SessionID: "s"}, false, nil)
	artifact.ConfigureOptimization(OptimizationSettings{Artifacts: true, ArtifactThreshold: 2048, CompactDescriptions: true})
	artifact.Sync(nil)
	if !slices.Contains(toolNames(artifact.listing.Load().tools), ReadArtifactTool) {
		t.Fatal("read_artifact missing in artifact mode")
	}
	for _, s := range []*Server{inline, artifact} {
		want := s == artifact
		for _, tool := range s.listing.Load().tools {
			if tool.Name == ReadArtifactTool &&
				(!strings.HasPrefix(tool.Description, "For an array count") || !strings.Contains(tool.Description, `"pointer": "/items"`)) {
				t.Fatalf("missing count-first guidance: %q", tool.Description)
			}
			if tool.Name == "k8s.read" && strings.Contains(tool.Description, artifactDeliveryHint) != want {
				t.Fatalf("wrong listed delivery hint in artifact mode %t: %q", want, tool.Description)
			}
		}
		hits := s.indexedSearch(t.Context(), s.fallback, "k8s.read", 1)
		if len(hits) != 1 || strings.Contains(hits[0].Description, artifactDeliveryHint) != want {
			t.Fatalf("wrong search delivery hint in artifact mode %t: %+v", want, hits)
		}
	}
	if r := artifact.shapeResult(t.Context(), request, "k8s.read", bigResult(t, 1500)); spilled(r) {
		t.Fatal("result under the threshold spilled")
	}
	if r := artifact.shapeResult(t.Context(), request, "k8s.read", bigResult(t, 3000)); !spilled(r) {
		t.Fatal("result over the configured threshold not spilled")
	}
}
