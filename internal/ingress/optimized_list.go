package ingress

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"airlock/internal/broker"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// optimizedList filters the complete catalog before applying pagination.
func (s *Server) optimizedList(ctx context.Context, request *mcp.ListToolsRequest, next mcp.MethodHandler) (mcp.Result, error) {
	principal := s.sessionPrincipal(request)
	if principal.SessionID == "" && request.Session != nil {
		principal.SessionID = request.Session.ID()
	}
	active := s.activated(ctx, principal)
	original := ""
	if request.Params != nil {
		original = request.Params.Cursor
	}
	copied := *request
	params := mcp.ListToolsParams{}
	if request.Params != nil {
		params = *request.Params
	}
	params.Cursor = ""
	copied.Params = &params
	tools := []*mcp.Tool{}
	seen := map[string]bool{}
	for {
		result, err := next(ctx, "tools/list", &copied)
		if err != nil {
			return nil, err
		}
		page, ok := result.(*mcp.ListToolsResult)
		if !ok {
			return nil, fmt.Errorf("invalid tools/list result")
		}
		for _, tool := range page.Tools {
			name := tool.Name
			meta := name == QueryArtifactTool || name == SearchToolsTool || name == CallToolTool || name == broker.ExecutePlanTool || name == broker.PlanStatusTool || name == RequestAccessTool || name == AccessOptionsTool
			if principal.AccountKind == broker.AccountKindService && (name == RequestAccessTool || name == AccessOptionsTool) {
				continue
			}
			for _, plan := range s.compositePlans() {
				if name == plan.Name && s.compositeVisible(ctx, principal, plan) {
					meta = true
				}
			}
			if !meta {
				if !s.Search.listed(name) && !active[name] {
					continue
				}
				if _, err := s.current().Resolve(ctx, principal, broker.KindTool, name); err != nil {
					continue
				}
			}
			tools = append(tools, tool)
		}
		if page.NextCursor == "" {
			break
		}
		if seen[page.NextCursor] {
			return nil, fmt.Errorf("repeated tools/list cursor")
		}
		seen[page.NextCursor] = true
		params.Cursor = page.NextCursor
	}
	slices.SortFunc(tools, func(a, b *mcp.Tool) int { return strings.Compare(a.Name, b.Name) })
	raw, _ := json.Marshal(tools, json.Deterministic(true))
	version := fmt.Sprintf("%x", sha256.Sum256(raw))
	offset := 0
	if original != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(original)
		if err != nil {
			return nil, fmt.Errorf("invalid tools cursor")
		}
		parts := strings.Split(string(decoded), ":")
		if len(parts) != 2 || parts[0] != version {
			return nil, fmt.Errorf("tool catalog changed; restart tools/list")
		}
		offset, err = strconv.Atoi(parts[1])
		if err != nil || offset < 0 || offset > len(tools) {
			return nil, fmt.Errorf("invalid tools cursor")
		}
	}
	end := min(offset+100, len(tools))
	result := &mcp.ListToolsResult{Tools: tools[offset:end]}
	if end < len(tools) {
		result.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%s:%d", version, end)))
	}
	return result, nil
}
