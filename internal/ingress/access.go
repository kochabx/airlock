package ingress

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// JIT self-service over MCP: an agent asks for a write window for itself
// and a reviewer approves it in the console. The window's subject is always
// the authenticated caller.
const (
	RequestAccessTool = "gateway.request_access"
	AccessOptionsTool = "gateway.access_options"
)

// Access backs the JIT self-service tools.
type Access struct {
	Desk  broker.GrantDesk
	Audit broker.AuditSink
}

func (s *Server) registerAccess() {
	s.addTool(&mcp.Tool{
		Name: AccessOptionsTool,
		Description: "List the environments, upstreams and resource scopes you may request a JIT write window for, " +
			"and your own windows with their state. Scope choices appear under scopes only when a " +
			"scoped write tool exists; otherwise name upstreams. Call this before " + RequestAccessTool + ".",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
		InputSchema: map[string]any{"type": "object", "additionalProperties": false},
	})
	list := func(maxLength int) map[string]any {
		return map[string]any{
			"type": "array", "maxItems": 32, "uniqueItems": true,
			"items": map[string]any{"type": "string", "minLength": 1, "maxLength": maxLength},
		}
	}
	s.addTool(&mcp.Tool{
		Name: RequestAccessTool,
		Description: "Request a time-boxed JIT window for your own write calls: while a reviewer-approved window " +
			"is active, writes in its environment and scope skip per-call approval (they are still policy-checked " +
			"and recorded). Pick values from " + AccessOptionsTool + "; name scopes, upstreams or both.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"environment": map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
				"scopes": map[string]any{
					"type":                 "object",
					"maxProperties":        32,
					"additionalProperties": list(253),
				},
				"upstreams":  list(64),
				"ttlSeconds": map[string]any{"type": "integer", "minimum": 60, "maximum": 86400},
				"reason":     map[string]any{"type": "string", "minLength": 1, "maxLength": 500},
			},
			"required":             []string{"environment", "ttlSeconds", "reason"},
			"additionalProperties": false,
		},
	})
}

// callAccess serves the self-service tools; ok is false for other names.
func (s *Server) callAccess(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, bool) {
	name := request.Params.Name
	if s.Access == nil || (name != AccessOptionsTool && name != RequestAccessTool) {
		return nil, false
	}
	principal := s.principal(request)
	if principal.AccountKind == broker.AccountKindService {
		return toolError("service accounts cannot request JIT access"), true
	}
	if name == AccessOptionsTool {
		opts, err := s.Access.Desk.GrantOptions(ctx, principal)
		if err != nil {
			return toolError("access options unavailable"), true
		}
		mine, err := s.Access.Desk.MyGrants(ctx, principal)
		if err != nil {
			return toolError("access windows unavailable"), true
		}
		return jsonResult(map[string]any{"options": opts, "windows": mine}), true
	}
	var in struct {
		Environment string              `json:"environment"`
		Scopes      map[string][]string `json:"scopes"`
		Upstreams   []string            `json:"upstreams"`
		TTLSeconds  int                 `json:"ttlSeconds"`
		Reason      string              `json:"reason"`
	}
	if err := json.Unmarshal(request.Params.Arguments, &in, json.RejectUnknownMembers(true)); err != nil {
		return toolError(RequestAccessTool + " arguments do not match its schema"), true
	}
	event := broker.AuditEvent{
		Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: principal.Subject,
		Agent: principal.Agent, Tool: "jit_request", Decision: string(broker.DecisionAllow),
		Result: "grant_intent", Reason: in.Reason,
	}
	if s.Access.Audit == nil || s.Access.Audit.Write(ctx, event) != nil {
		return toolError("audit unavailable; the request was not recorded"), true
	}
	id, err := s.Access.Desk.RequestGrant(ctx, broker.GrantRequest{
		Environment: in.Environment, Scopes: in.Scopes, Upstreams: in.Upstreams,
		TTLSeconds: in.TTLSeconds, Reason: in.Reason,
	}, principal)
	switch {
	case errors.Is(err, broker.ErrPlanConflict):
		return toolError(err.Error()), true
	case err != nil:
		return toolError("access window could not be requested"), true
	}
	return jsonResult(map[string]any{
		"id": id, "state": string(plans.GrantPending),
		"next": fmt.Sprintf("Ask a reviewer to approve window %s in the console; it applies to your writes once active.", id),
	}), true
}

func jsonResult(v any) *mcp.CallToolResult {
	raw, err := json.Marshal(v)
	if err != nil {
		return toolError("internal gateway error")
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}, StructuredContent: v}
}
