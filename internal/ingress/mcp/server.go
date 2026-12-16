// Package mcp connects MCP clients to the broker pipeline over stdio or
// Streamable HTTP, authenticates them per request, and shows each principal
// only the capabilities it may use.
package mcp

import (
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	Version         = "0.1.0"
	notifyTimeout   = 5 * time.Second
	contentTypeJSON = "application/json"
)

// Server exposes capability views as MCP tools, resource templates and
// prompts and runs every request, including unknown names, through the pipeline.
type Server struct {
	stdioSessionID string
	logger         *slog.Logger
	MCP            *mcp.Server
	pipeline       *broker.Pipeline
	current        func() broker.CapabilityCatalog
	fallback       broker.Principal
	plans          bool
	// Search, when set before Sync, lists only some tools and adds the
	// gateway.search_tools and gateway.call_tool meta tools.
	optimization optimizationState
	index        searchIndex
	// ArtifactAuthorize re-checks an artifact read without side effects.
	ArtifactAuthorize func(context.Context, *broker.Call) error
	// MetaGuard applies coarse quotas and the session call budget to the
	// gateway's own meta tools (search, access requests, artifact reads).
	MetaGuard       func(context.Context, *broker.Call) error
	AuditMeta       func(context.Context, *broker.Call, *broker.Result) (*broker.Result, error)
	CompositeEgress func(context.Context, *broker.Call, *broker.Result) (*broker.Result, error)
	SecurityVersion func() string
	// Sessions keeps activated tools and artifacts (memory by default;
	// left nil it falls back to a per-server memory store).
	Sessions         broker.SessionStore
	fallbackSessions broker.SessionStore
	Search           *ToolSearch
	// Access, when set before Sync, adds the JIT self-service tools.
	Access *Access

	mu    sync.Mutex
	tools map[string]bool
	// known is the tool set the last Sync published, read without s.mu on
	// every call.
	known atomic.Pointer[map[string]bool]
	// registry collects the tools registered by the Sync in progress;
	// listing is the immutable sorted snapshot the last Sync published.
	registry  map[string]*mcp.Tool
	listing   atomic.Pointer[toolListing]
	resources map[string]bool
	prompts   map[string]bool
	// OnSessionEnd is called with a session ID when a stdio client disconnects.
	OnSessionEnd func(session string)
}

// NewServer registers every capability in the current view. fallback is the
// principal for transports without per-request authentication (stdio).
func NewServer(
	pipeline *broker.Pipeline,
	current func() broker.CapabilityCatalog,
	fallback broker.Principal,
	executePlans bool,
	logger *slog.Logger,
) *Server {
	s := &Server{logger: logger, stdioSessionID: uuid.NewV7().String(),
		MCP: mcp.NewServer(
			&mcp.Implementation{Name: "airlock", Version: Version},
			&mcp.ServerOptions{Logger: logger},
		),
		pipeline: pipeline, current: current, fallback: fallback, plans: executePlans,
		tools: map[string]bool{}, resources: map[string]bool{}, prompts: map[string]bool{},
		fallbackSessions: newSessions(),
	}
	s.Sessions = s.fallbackSessions
	s.Sync(nil)
	s.MCP.AddReceivingMiddleware(s.middleware)
	return s
}

type extraRequest interface{ GetExtra() *mcp.RequestExtra }

// principal returns the authenticated principal of a request.
func (s *Server) principal(req any) broker.Principal {
	if r, ok := req.(extraRequest); ok && r.GetExtra() != nil && r.GetExtra().TokenInfo != nil {
		if p, ok := r.GetExtra().TokenInfo.Extra[httpserver.PrincipalKey].(broker.Principal); ok {
			return p
		}
	}
	return s.fallback
}

func (s *Server) middleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		principal := s.principal(req)
		if principal.SessionID == "" {
			if r, ok := req.(*mcp.ListToolsRequest); ok && r.Session != nil {
				principal.SessionID = r.Session.ID()
			}
		}
		if request, ok := req.(*mcp.CallToolRequest); ok && request.Params != nil {
			if known := s.known.Load(); known == nil || !(*known)[request.Params.Name] {
				// Unknown tools still reach the pipeline so they are denied and audited.
				return s.callTool(ctx, request)
			}
			return next(ctx, method, req)
		}
		if request, ok := req.(*mcp.ListToolsRequest); ok && s.Search != nil {
			return s.optimizedList(ctx, request)
		}
		result, err := next(ctx, method, req)
		if err != nil {
			return result, err
		}
		switch info := result.(type) {
		case *mcp.InitializeResult:
			if err := httpserver.RegisterMCPSession(ctx, req); err != nil {
				return nil, err
			}
			if s.artifactsEnabled() {
				info.Instructions = strings.TrimSpace(info.Instructions + "\n\n" + artifactInstructions)
			}
		case *mcp.DiscoverResult:
			if s.artifactsEnabled() {
				info.Instructions = strings.TrimSpace(info.Instructions + "\n\n" + artifactInstructions)
			}
		}
		// Only listings are filtered per caller; other results pass as is,
		// without loading the session's activations.
		switch result.(type) {
		case *mcp.ListToolsResult, *mcp.ListResourceTemplatesResult, *mcp.ListPromptsResult:
		default:
			return result, nil
		}
		view := s.current()
		var active map[string]bool
		if s.Search != nil {
			active = s.activated(ctx, principal)
		}
		var plans map[string]protocol.Composite
		if _, ok := result.(*mcp.ListToolsResult); ok {
			plans = s.compositeIndex()
		}
		visible := func(kind, name string) bool {
			if kind == broker.KindTool {
				return s.toolVisible(ctx, principal, name, active, plans)
			}
			_, err := view.Resolve(ctx, principal, kind, name)
			return err == nil
		}
		switch r := result.(type) {
		case *mcp.ListToolsResult:
			r.Tools = slices.DeleteFunc(r.Tools, func(t *mcp.Tool) bool { return !visible(broker.KindTool, t.Name) })
		case *mcp.ListResourceTemplatesResult:
			r.ResourceTemplates = slices.DeleteFunc(r.ResourceTemplates, func(t *mcp.ResourceTemplate) bool {
				return !visible(broker.KindResource, t.Name)
			})
		case *mcp.ListPromptsResult:
			r.Prompts = slices.DeleteFunc(r.Prompts, func(p *mcp.Prompt) bool { return !visible(broker.KindPrompt, p.Name) })
		}
		return result, nil
	}
}

func (s *Server) newCall(req any, sessionID, kind, name string, raw []byte) *broker.Call {
	principal := s.principal(req)
	if s.sessionScoped() {
		principal = s.sessionPrincipal(req)
	}
	if principal.SessionID == "" && sessionID != "" {
		principal.SessionID = sessionID
	}
	return &broker.Call{
		TraceID:   uuid.NewV7().String(),
		Timestamp: time.Now().UTC(),
		Kind:      kind,
		Name:      name,
		Principal: principal,
		RawArgs:   raw,
	}
}

func (s *Server) callToolInner(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	id := ""
	if request.Session != nil {
		id = request.Session.ID()
	}
	name, raw := request.Params.Name, []byte(request.Params.Arguments)
	if s.isMetaTool(name) && s.MetaGuard != nil {
		call := s.newCall(request, id, broker.KindTool, name, nil)
		call.Binding = broker.BindingMeta{Name: name, Access: broker.AccessRead}
		if err := s.MetaGuard(ctx, call); err != nil {
			return explainedError(broker.Explain(call, err)), nil
		}
	}
	if result, ok := s.callAccess(ctx, request); ok {
		return result, nil
	}
	if name == ReadArtifactTool {
		if !s.artifactsEnabled() {
			return toolError("temporary result storage is disabled"), nil
		}
		return s.queryArtifact(ctx, request), nil
	}
	if s.Search != nil {
		switch name {
		case SearchToolsTool:
			return s.searchTools(ctx, request), nil
		case CallToolTool:
			var problem string
			if name, raw, problem = unwrapCall(raw); problem != "" {
				return toolError(problem), nil
			}
		}
	}
	for _, plan := range s.compositePlans() {
		if name == plan.Name {
			if request.Params.Name != name {
				inner, params := *request, *request.Params
				params.Name, params.Arguments = name, raw
				inner.Params = &params
				request = &inner
			}
			return s.executeComposite(ctx, request, plan), nil
		}
	}
	call := s.newCall(request, id, broker.KindTool, name, raw)
	call.AllowDeferredJSON = name != broker.ExecutePlanTool && ctx.Value(compositeParentKey{}) == nil
	if token := request.Params.GetProgressToken(); token != nil && request.Session != nil {
		session := request.Session
		notify := context.WithoutCancel(ctx)
		ctx = protocol.WithProgressSink(ctx, func(p protocol.Progress) {
			send, cancel := context.WithTimeout(notify, notifyTimeout)
			defer cancel()
			_ = session.NotifyProgress(
				send,
				&mcp.ProgressNotificationParams{
					ProgressToken: token,
					Progress:      p.Progress,
					Total:         p.Total,
					Message:       p.Message,
				},
			)
		})
	}
	result, err := s.pipeline.Execute(ctx, call)
	if trace := compositeTraceFrom(ctx); trace != nil {
		trace.record(call, result)
	}
	if err != nil {
		return explainedError(broker.Explain(call, err)), nil
	}
	if call.Binding.Access != broker.AccessRead || name == broker.ExecutePlanTool || call.Executing ||
		ctx.Value(compositeParentKey{}) != nil {
		return toolResult(result), nil
	}
	return s.shapeResult(ctx, request, name, result), nil
}

// Run serves one client over transport and reports when its session ends.
func (s *Server) Run(ctx context.Context, transport mcp.Transport) error {
	session, err := s.MCP.Connect(ctx, transport, nil)
	if err != nil {
		return err
	}
	err = session.Wait()
	if s.OnSessionEnd != nil {
		s.OnSessionEnd(session.ID())
		if session.ID() == "" {
			s.OnSessionEnd(s.stdioSessionID)
			s.OnSessionEnd(s.fallback.Subject + "/" + s.fallback.Agent)
		}
	}
	return err
}

func explainedError(e broker.Explanation) *mcp.CallToolResult {
	result := toolError(e.Message)
	result.StructuredContent = map[string]any{
		"error":     e.Code,
		"message":   e.Message,
		"hint":      e.Hint,
		"retryable": e.Retryable,
	}
	return result
}

func toolError(message string) *mcp.CallToolResult {
	result := &mcp.CallToolResult{}
	result.SetError(errors.New(message))
	return result
}

func resultText(result *broker.Result) string {
	if result.Text != "" {
		return result.Text
	}
	raw, _ := json.Marshal(result.Data)
	return string(raw)
}

func toolResult(result *broker.Result) *mcp.CallToolResult {
	out := &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: resultText(result)}}}
	if data, ok := result.Data.(map[string]any); ok {
		out.StructuredContent = data
	}
	if meta := airlockMeta(result.Metadata, "inline"); meta != nil {
		out.Meta = meta
	}
	appendAirlockNotice(out, result.Metadata)
	return out
}

func planIDSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"properties":           map[string]any{broker.PlanIDArg: map[string]any{"type": "string"}},
		"required":             []string{broker.PlanIDArg},
		"additionalProperties": false,
	}
}

func (s *Server) sessions() broker.SessionStore {
	if s.Sessions != nil {
		return s.Sessions
	}
	if s.fallbackSessions != nil {
		return s.fallbackSessions
	}
	return noSessions{}
}
