package ingress

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"path"
	"slices"
	"strings"

	"airlock/internal/broker"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Gateway meta tools for on-demand tool discovery.
const (
	SearchToolsTool = "gateway.search_tools"
	CallToolTool    = "gateway.call_tool"
)

// ToolSearch keeps tools/list short when a principal can see many tools:
// only the AlwaysList globs and the gateway tools are listed, and the model
// finds the rest with gateway.search_tools and runs them through
// gateway.call_tool. A proxied call goes through the pipeline under the
// real tool's name, so authorization, policy, approval and audit are the
// same as a direct call; search only returns tools the caller may use.
type ToolSearch struct {
	AlwaysList []string // tool name globs that stay in tools/list
	MaxResults int      // default 8, at most 25
}

func (t *ToolSearch) listed(name string) bool {
	for _, glob := range t.AlwaysList {
		if ok, _ := path.Match(glob, name); ok {
			return true
		}
	}
	return false
}

func (s *Server) registerSearch() {
	s.MCP.AddTool(
		&mcp.Tool{
			Name:        SearchToolsTool,
			Description: "Find gateway tools by keywords (for example \"pod logs\" or \"deployment scale\"). Returns names, descriptions and argument schemas of matching tools you may use; run one with " + CallToolTool + ".",
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
			InputSchema: map[string]any{
				"type": "object", "properties": map[string]any{
					"query": map[string]any{"type": "string", "minLength": 1, "maxLength": 200},
					"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 25},
				}, "required": []string{"query"}, "additionalProperties": false,
			},
		},
		s.callTool,
	)
	s.MCP.AddTool(
		&mcp.Tool{
			Name:        CallToolTool,
			Description: "Run a tool found with " + SearchToolsTool + ": pass its exact name and arguments matching its schema. The call is checked exactly like a direct call.",
			InputSchema: map[string]any{
				"type": "object", "properties": map[string]any{
					"name":      map[string]any{"type": "string", "minLength": 1, "maxLength": 200},
					"arguments": map[string]any{"type": "object"},
				}, "required": []string{"name"}, "additionalProperties": false,
			},
		},
		s.callTool,
	)
}

// unwrapCall turns a gateway.call_tool request into the inner tool's name
// and arguments. Gateway tools are refused: they are always listed, and
// nesting would only obscure the audit trail.
func unwrapCall(raw []byte) (string, []byte, string) {
	var in struct {
		Name      string         `json:"name"`
		Arguments jsontext.Value `json:"arguments"`
	}
	if err := json.Unmarshal(raw, &in); err != nil || in.Name == "" {
		return "", nil, "gateway.call_tool needs {\"name\": ..., \"arguments\": {...}}"
	}
	if strings.HasPrefix(in.Name, "gateway.") {
		return "", nil, "call gateway tools directly, not through gateway.call_tool"
	}
	args := []byte(in.Arguments)
	if len(args) == 0 || string(args) == "null" {
		args = []byte("{}")
	}
	return in.Name, args, ""
}

type searchHit struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	ReadOnly    bool           `json:"readOnly"`
	InputSchema map[string]any `json:"inputSchema"`
	score       int
}

func (s *Server) searchTools(ctx context.Context, request *mcp.CallToolRequest) *mcp.CallToolResult {
	var in struct {
		Query string `json:"query"`
		Limit int    `json:"limit"`
	}
	if err := json.Unmarshal(request.Params.Arguments, &in); err != nil || strings.TrimSpace(in.Query) == "" ||
		len(in.Query) > 200 {
		return toolError("gateway.search_tools needs a non-empty query")
	}
	limit := s.Search.MaxResults
	if limit <= 0 {
		limit = 8
	}
	if in.Limit > 0 {
		limit = min(in.Limit, 25)
	}
	terms := strings.Fields(strings.ToLower(strings.NewReplacer("_", " ", ".", " ", "-", " ").Replace(in.Query)))
	principal := s.principal(request)
	view := s.current()
	var hits []searchHit
	for _, b := range view.All(broker.KindTool) {
		if _, err := view.Resolve(ctx, principal, broker.KindTool, b.Name); err != nil {
			continue
		}
		name, description := strings.ToLower(b.Name), strings.ToLower(b.Description)
		score := 0
		for _, term := range terms {
			if strings.Contains(name, term) {
				score += 3
			}
			if strings.Contains(description, term) {
				score++
			}
		}
		if score > 0 {
			d := b.Exposed()
			hits = append(
				hits,
				searchHit{
					Name:        d.Name,
					Description: d.Description,
					ReadOnly:    b.Access == broker.AccessRead,
					InputSchema: d.InputSchema,
					score:       score,
				},
			)
		}
	}
	slices.SortFunc(hits, func(a, b searchHit) int {
		if a.score != b.score {
			return b.score - a.score
		}
		return strings.Compare(a.Name, b.Name)
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	data := map[string]any{
		"tools": hits,
		"hint":  "Run a tool with " + CallToolTool + " {\"name\": ..., \"arguments\": {...}}.",
	}
	if len(hits) == 0 {
		data["hint"] = "No matching tools you may use; try other keywords."
	}
	text, _ := json.Marshal(data)
	encoded := map[string]any{}
	_ = json.Unmarshal(text, &encoded)
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(text)}}, StructuredContent: encoded}
}
