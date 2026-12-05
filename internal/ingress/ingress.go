// Package ingress connects MCP clients to the broker pipeline over stdio or
// Streamable HTTP, authenticates them per request, and shows each principal
// only the capabilities it may use.
package ingress

import (
	"airlock/internal/storage/session"
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"
	"uuid"

	"airlock/internal/broker"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const Version = "0.2.0"

// principalKey carries the authenticated principal in auth.TokenInfo.Extra.
const principalKey = "airlock.principal"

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
	optimization      optimizationState
	index             searchIndex
	ArtifactAuthorize func(context.Context, *broker.Call) error
	AuditMeta         func(context.Context, *broker.Call, *broker.Result) (*broker.Result, error)
	CompositeEgress   func(context.Context, *broker.Call, *broker.Result) (*broker.Result, error)
	SecurityVersion   func() string
	Optimized         bool
	Projection        map[string][]string
	Composites        []broker.Composite
	// Sessions keeps activated tools and artifacts (memory by default).
	Sessions SessionStore
	Search   *ToolSearch
	// Access, when set before Sync, adds the JIT self-service tools.
	Access *Access

	mu        sync.Mutex
	tools     map[string]bool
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
		Sessions: &session.MemorySessions{},
	}
	s.Sync(nil)
	s.MCP.AddReceivingMiddleware(s.middleware)
	return s
}

// PromptArguments returns downstream argument definitions for a prompt binding.
type PromptArguments func(binding broker.BindingMeta) []*mcp.PromptArgument

// Sync registers new capabilities and removes ones no longer in the view.
func (s *Server) Sync(arguments PromptArguments) {
	s.mu.Lock()
	defer s.mu.Unlock()
	view := s.current()
	s.rebuildIndex(view.All(broker.KindTool))
	seen := map[string]bool{}
	for _, b := range view.All(broker.KindTool) {
		d := b.Exposed()
		if s.optimizationEnabled() || s.Search != nil && s.Search.Optimized {
			d.InputSchema = compactSchema(d.InputSchema).(map[string]any)
			d.Description = shortDescription(d.Description)
		}
		seen[d.Name] = true
		// Write tools can arrive with a reload (a newly approved rule tool):
		// the plan tools follow them and then stay for plans already made.
		s.plans = s.plans || b.Access == broker.AccessWrite
		s.MCP.AddTool(
			&mcp.Tool{
				Name:        d.Name,
				Description: d.Description,
				InputSchema: d.InputSchema,
				Annotations: &mcp.ToolAnnotations{ReadOnlyHint: b.Access == broker.AccessRead},
			},
			s.callTool,
		)
	}
	if s.plans {
		seen[broker.ExecutePlanTool] = true
		s.MCP.AddTool(
			&mcp.Tool{
				Name:        broker.ExecutePlanTool,
				Description: "Execute a previously authorized plan by ID.",
				InputSchema: planIDSchema(),
			},
			s.callTool,
		)
		seen[broker.PlanStatusTool] = true
		s.MCP.AddTool(
			&mcp.Tool{
				Name:        broker.PlanStatusTool,
				Description: "Read a plan's state (planned, approved, executing, succeeded, failed, unknown, ...) and its redacted result summary.",
				Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
				InputSchema: planIDSchema(),
			},
			s.callTool,
		)
	}
	if s.Search != nil {
		seen[SearchToolsTool], seen[CallToolTool] = true, true
		s.registerSearch()
	}
	if s.Access != nil && s.plans {
		seen[RequestAccessTool], seen[AccessOptionsTool] = true, true
		s.registerAccess()
	}
	if s.optimizationEnabled() {
		seen[QueryArtifactTool] = true
		s.MCP.AddTool(&mcp.Tool{Name: QueryArtifactTool, Description: "Read a temporary tool result by artifact_id, JSON pointer and array offset/limit.", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}, InputSchema: map[string]any{"type": "object", "properties": map[string]any{"artifact_id": map[string]any{"type": "string"}, "pointer": map[string]any{"type": "string"}, "offset": map[string]any{"type": "integer", "minimum": 0}, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 100}}, "required": []string{"artifact_id"}, "additionalProperties": false}}, s.callTool)
	}
	for _, plan := range s.compositePlans() {
		seen[plan.Name] = true
		s.MCP.AddTool(&mcp.Tool{Name: plan.Name, Description: plan.Description, InputSchema: plan.InputSchema, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, s.callTool)
	}
	s.tools = removeStale(s.tools, seen, func(names ...string) { s.MCP.RemoveTools(names...) })

	seen = map[string]bool{}
	for _, b := range view.All(broker.KindResource) {
		seen[b.Downstream] = true
		s.MCP.AddResourceTemplate(
			&mcp.ResourceTemplate{Name: b.Name, Description: b.Description, URITemplate: b.Downstream},
			s.readResource,
		)
	}
	s.resources = removeStale(s.resources, seen, func(uris ...string) { s.MCP.RemoveResourceTemplates(uris...) })

	seen = map[string]bool{}
	for _, b := range view.All(broker.KindPrompt) {
		seen[b.Name] = true
		prompt := &mcp.Prompt{Name: b.Name, Description: b.Description}
		if arguments != nil {
			prompt.Arguments = arguments(b)
		}
		s.MCP.AddPrompt(prompt, s.getPrompt)
	}
	s.prompts = removeStale(s.prompts, seen, func(names ...string) { s.MCP.RemovePrompts(names...) })
}

func removeStale(registered, seen map[string]bool, remove func(...string)) map[string]bool {
	var stale []string
	for name := range registered {
		if !seen[name] {
			stale = append(stale, name)
		}
	}
	if len(stale) > 0 {
		remove(stale...)
	}
	return seen
}

type extraRequest interface{ GetExtra() *mcp.RequestExtra }

// principal returns the authenticated principal of a request.
func (s *Server) principal(req any) broker.Principal {
	if r, ok := req.(extraRequest); ok && r.GetExtra() != nil && r.GetExtra().TokenInfo != nil {
		if p, ok := r.GetExtra().TokenInfo.Extra[principalKey].(broker.Principal); ok {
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
			s.mu.Lock()
			known := s.tools[request.Params.Name]
			s.mu.Unlock()
			if !known {
				// Unknown tools still reach the pipeline so they are denied and audited.
				return s.callTool(ctx, request)
			}
		}
		if request, ok := req.(*mcp.ListToolsRequest); ok && s.Search != nil && s.Search.Optimized {
			return s.optimizedList(ctx, request, next)
		}
		result, err := next(ctx, method, req)
		if err != nil {
			return result, err
		}
		view := s.current()
		var active map[string]bool
		if s.Search != nil && s.Search.Optimized {
			active = s.activated(ctx, principal)
		}
		visible := func(kind, name string) bool {
			if principal.AccountKind == broker.AccountKindService && (name == RequestAccessTool || name == AccessOptionsTool) {
				return false
			}
			if kind == broker.KindTool && s.Optimized {
				if name == QueryArtifactTool {
					return true
				}
				for _, plan := range s.compositePlans() {
					if name == plan.Name {
						return s.compositeVisible(ctx, principal, plan)
					}
				}
			}
			if kind == broker.KindTool &&
				(name == broker.ExecutePlanTool || name == broker.PlanStatusTool || name == SearchToolsTool || name == CallToolTool ||
					name == RequestAccessTool || name == AccessOptionsTool) {
				return true
			}
			if kind == broker.KindTool && s.Search != nil && !s.Search.listed(name) && !active[name] {
				return false // found through gateway.search_tools instead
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
	if s.optimizationEnabled() {
		principal = s.sessionPrincipal(req)
	}
	// HTTP ingress already scoped the session to the caller; the SDK's
	// per-request ID only identifies stdio and stateful sessions.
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
	if result, ok := s.callAccess(ctx, request); ok {
		return result, nil
	}
	name, raw := request.Params.Name, []byte(request.Params.Arguments)
	if s.optimizationEnabled() && name == QueryArtifactTool {
		return s.queryArtifact(ctx, request), nil
	}
	for _, plan := range s.compositePlans() {
		if name == plan.Name {
			return s.executeComposite(ctx, request, plan), nil
		}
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
	call := s.newCall(request, id, broker.KindTool, name, raw)
	if token := request.Params.GetProgressToken(); token != nil && request.Session != nil {
		session := request.Session
		// Updates can arrive just after the result (see connector), so they
		// are sent on a context that outlives the request, but not forever.
		notify := context.WithoutCancel(ctx)
		ctx = broker.WithProgressSink(ctx, func(p broker.Progress) {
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
	if err != nil {
		return explainedError(broker.Explain(call, err)), nil
	}
	return s.shapeResult(ctx, request, name, result), nil
}

func (s *Server) readResource(ctx context.Context, request *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	id := ""
	if request.Session != nil {
		id = request.Session.ID()
	}
	call := s.newCall(request, id, broker.KindResource, request.Params.URI, nil)
	result, err := s.pipeline.Execute(ctx, call)
	if err != nil {
		if broker.Outcome(nil, err) == broker.OutcomeRejected {
			return nil, mcp.ResourceNotFoundError(request.Params.URI)
		}
		return nil, errors.New(broker.PublicMessage(err))
	}
	return &mcp.ReadResourceResult{
		Contents: []*mcp.ResourceContents{
			{URI: request.Params.URI, MIMEType: "application/json", Text: resultText(result)},
		},
	}, nil
}

func (s *Server) getPrompt(ctx context.Context, request *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
	id := ""
	if request.Session != nil {
		id = request.Session.ID()
	}
	raw, err := json.Marshal(request.Params.Arguments)
	if err != nil {
		return nil, err
	}
	call := s.newCall(request, id, broker.KindPrompt, request.Params.Name, raw)
	result, err := s.pipeline.Execute(ctx, call)
	if err != nil {
		return nil, errors.New(broker.PublicMessage(err))
	}
	return &mcp.GetPromptResult{
		Messages: []*mcp.PromptMessage{{Role: "user", Content: &mcp.TextContent{Text: resultText(result)}}},
	}, nil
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
			s.OnSessionEnd(s.fallback.Subject + "/" + s.fallback.Agent)
		}
	}
	return err
}

// explainedError returns a tool error the agent can act on: a stable code,
// a message, a hint and whether retrying may help.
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
	return out
}

// planIDSchema is the input schema of the plan meta-tools: one plan ID.
func planIDSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"properties":           map[string]any{broker.PlanIDArg: map[string]any{"type": "string"}},
		"required":             []string{broker.PlanIDArg},
		"additionalProperties": false,
	}
}
