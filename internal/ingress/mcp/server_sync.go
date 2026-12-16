package mcp

import (
	"context"
	"encoding/json/v2"
	"errors"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// PromptArguments returns downstream argument definitions for a prompt binding.
type PromptArguments func(binding broker.BindingMeta) []*mcp.PromptArgument

// Sync registers new capabilities and removes ones no longer in the view.
func (s *Server) Sync(arguments PromptArguments) {
	s.mu.Lock()
	defer s.mu.Unlock()
	view := s.current()
	s.rebuildIndex(view.All(broker.KindTool))
	s.registry = map[string]*mcp.Tool{}
	seen := map[string]bool{}
	for _, b := range view.All(broker.KindTool) {
		d := b.Exposed()
		if d.Name == ReadArtifactTool {
			continue
		}
		if s.compactDescriptions() {
			d.InputSchema = compactSchema(d.InputSchema).(map[string]any)
			d.Description = shortDescription(d.Description)
		}
		seen[d.Name] = true
		s.plans = s.plans || b.Access == broker.AccessWrite
		s.addTool(&mcp.Tool{
			Name:        d.Name,
			Description: d.Description,
			InputSchema: d.InputSchema,
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: b.Access == broker.AccessRead},
		})
	}
	if s.plans {
		seen[broker.ExecutePlanTool] = true
		s.addTool(&mcp.Tool{
			Name:        broker.ExecutePlanTool,
			Description: "Execute an existing plan using its plan_id when next_action is execute_plan. If awaiting human approval, share the review_url from the plan response and wait. Use gateway.plan_status if you need to check whether the plan is ready.",
			InputSchema: planIDSchema(),
		})
		seen[broker.PlanStatusTool] = true
		s.addTool(&mcp.Tool{
			Name:        broker.PlanStatusTool,
			Description: "Read a plan by plan_id and follow next_action: wait_for_approval, execute_plan, wait_for_result, or done. For wait_for_result, let the gateway finish and check later if needed. For done, report the state and result summary.",
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
			InputSchema: planIDSchema(),
		})
	}
	if s.Search != nil {
		seen[SearchToolsTool], seen[CallToolTool] = true, true
		s.registerSearch()
	}
	if s.Access != nil && s.plans {
		seen[RequestAccessTool], seen[AccessOptionsTool] = true, true
		s.registerAccess()
	}
	if s.artifactsEnabled() {
		seen[ReadArtifactTool] = true
		s.addTool(
			&mcp.Tool{
				Name:         ReadArtifactTool,
				Description:  readArtifactDescription,
				OutputSchema: artifactOutputSchema(),
				Annotations:  &mcp.ToolAnnotations{ReadOnlyHint: true},
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"artifact_id": map[string]any{"type": "string", "description": "The exact artifact_id from an artifact-spilled tool response {artifact_id, structure, next_step} in this MCP session."},
						"operation": map[string]any{
							"type": "string", "enum": []string{artifactReadOperation, artifactCountOperation, artifactInspectOperation},
							"default": artifactReadOperation, "description": "count returns only the selected array length in total. read retrieves data. inspect lists the keys and arrays under the pointer.",
						},
						"pointer": map[string]any{"type": "string", "description": "JSON Pointer into the saved payload, taken from structure.arrays or structure.keys in the artifact handle. \"\" selects the root."},
						"offset":  map[string]any{"type": "integer", "minimum": 0, "description": "First array item or text character to read. Use next_offset to continue."},
						"limit": map[string]any{
							"type": "integer", "minimum": 1, "maximum": queryBudgetBytes,
							"description": "Array items per page (at most 100, default 10) or the most text characters to return. Omit it for text to get the largest page.",
						},
					},
					"required":             []string{"artifact_id"},
					"additionalProperties": false,
				},
			},
		)
	}
	for _, plan := range s.compositePlans() {
		seen[plan.Name] = true
		s.addTool(
			&mcp.Tool{
				Name:        plan.Name,
				Description: plan.Description,
				InputSchema: plan.InputSchema,
				Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
			},
		)
	}
	s.tools = removeStale(s.tools, seen, func(names ...string) { s.MCP.RemoveTools(names...) })
	s.known.Store(&s.tools)
	s.publishListing()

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
			{URI: request.Params.URI, MIMEType: contentTypeJSON, Text: resultText(result)},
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
