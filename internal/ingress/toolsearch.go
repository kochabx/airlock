package ingress

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"path"
	"strings"
	"unicode/utf8"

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
	description := "Find tools by name, aliases or keywords and activate them for this session. Search when the tool or its schema is unknown. Reuse returned names and schemas for later calls through " + CallToolTool + " without repeating discovery."
	s.addTool(&mcp.Tool{
		Name:        SearchToolsTool,
		Description: description,
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
		InputSchema: map[string]any{
			"type": "object", "properties": map[string]any{
				"query": map[string]any{"type": "string", "minLength": 1, "maxLength": 200},
				"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 25},
			}, "required": []string{"query"}, "additionalProperties": false,
		},
	})
	s.addTool(&mcp.Tool{
		Name:        CallToolTool,
		Description: "Run a gateway tool by exact name with arguments matching its schema. Call directly if you know both. Use " + SearchToolsTool + " when the name or schema is unknown.",
		InputSchema: map[string]any{
			"type": "object", "properties": map[string]any{
				"name":      map[string]any{"type": "string", "minLength": 1, "maxLength": 200},
				"arguments": map[string]any{"type": "object"},
			}, "required": []string{"name"}, "additionalProperties": false,
		},
	})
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
	if in.Name == ReadArtifactTool || strings.HasPrefix(in.Name, "gateway.") {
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
	err := json.Unmarshal(request.Params.Arguments, &in, json.RejectUnknownMembers(true))
	if err != nil || strings.TrimSpace(in.Query) == "" || utf8.RuneCountInString(in.Query) > 200 {
		return toolError("gateway.search_tools needs a non-empty query")
	}
	limit := s.Search.MaxResults
	if limit <= 0 {
		limit = 8
	}
	if in.Limit > 0 {
		limit = min(in.Limit, 25)
	}
	principal := s.sessionPrincipal(request)
	if principal.SessionID == "" && request.Session != nil {
		principal.SessionID = request.Session.ID()
	}
	hits := s.indexedSearch(ctx, principal, in.Query, limit)
	names := make([]string, 0, len(hits))
	for _, hit := range hits {
		names = append(names, hit.Name)
	}
	s.activate(ctx, principal, names)
	data := map[string]any{
		"tools": hits,
		"hint": "Reuse these names and schemas for later calls through " + CallToolTool +
			"; search again only when you need another tool or a schema changed.",
	}
	if len(hits) == 0 {
		data["hint"] = "No matching tools you may use; try other keywords."
	}
	text, _ := json.Marshal(data)
	encoded := map[string]any{}
	_ = json.Unmarshal(text, &encoded)
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(text)}}, StructuredContent: encoded}
}
