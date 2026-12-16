package mcp

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func pointer(root any, path string) (any, error) {
	if path == "" {
		return root, nil
	}
	if !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("JSON pointer must start with /")
	}
	for part := range strings.SplitSeq(path[1:], "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		switch value := root.(type) {
		case map[string]any:
			var ok bool
			root, ok = value[part]
			if !ok {
				return nil, fmt.Errorf("pointer field unavailable")
			}
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(value) {
				return nil, fmt.Errorf("pointer index unavailable")
			}
			root = value[i]
		default:
			return nil, fmt.Errorf("pointer traverses scalar")
		}
	}
	return root, nil
}

// A reference is an object containing only $ref, addressed under /input or /steps.
func render(value any, root map[string]any) (any, error) {
	switch value := value.(type) {
	case map[string]any:
		if ref, ok := value["$ref"].(string); ok && len(value) == 1 {
			return pointer(root, ref)
		}
		out := map[string]any{}
		for key, item := range value {
			v, err := render(item, root)
			if err != nil {
				return nil, err
			}
			out[key] = v
		}
		return out, nil
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			v, err := render(item, root)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	default:
		return value, nil
	}
}

func (s *Server) compositeVisible(ctx context.Context, p broker.Principal, plan protocol.Composite) bool {
	for _, step := range plan.Steps {
		binding, err := s.current().Resolve(ctx, p, broker.KindTool, step.Tool)
		if err != nil || binding.Access != broker.AccessRead {
			return false
		}
	}
	return true
}

func (s *Server) executeComposite(ctx context.Context, request *mcp.CallToolRequest, plan protocol.Composite) *mcp.CallToolResult {
	if !s.compositeVisible(ctx, s.principal(request), plan) {
		return toolError("composite unavailable for this caller")
	}
	var input map[string]any
	rawInput := request.Params.Arguments
	if len(rawInput) == 0 {
		rawInput = []byte("{}")
	}
	if json.Unmarshal(rawInput, &input) != nil || input == nil {
		return toolError("arguments must be an object")
	}
	resolved := s.settings().compositeSchemas[plan.Name]
	if resolved == nil {
		return toolError("invalid composite schema")
	}
	if resolved.Validate(input) != nil {
		return toolError("arguments must match the composite input schema")
	}
	trace := &compositeTrace{}
	ctx = broker.WithReadOnlyExecution(context.WithValue(withCompositeTrace(ctx, trace), compositeParentKey{}, plan.Name))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	results := map[string]any{}
	signals := map[string]chan struct{}{}
	for _, step := range plan.Steps {
		signals[step.ID] = make(chan struct{})
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	failures := map[string]any{}
	semaphore := make(chan struct{}, 4)
	for _, step := range plan.Steps {
		wg.Go(func() {
			defer close(signals[step.ID])
			s.runCompositeStep(ctx, cancel, request, step, input, signals, semaphore, &mu, results, failures)
		})
	}
	wg.Wait()
	if len(failures) > 0 {
		return jsonToolResult(map[string]any{"error": "composite_step_failed", "steps": failures}, true)
	}
	if ctx.Err() != nil {
		return toolError("composite canceled")
	}

	output := any(results)
	var err error
	if plan.Output != nil {
		output, err = render(plan.Output, map[string]any{"input": input, "steps": results})
		if err != nil {
			return toolError("composite output reference unavailable")
		}
	}
	if s.CompositeEgress != nil {
		id := ""
		if request.Session != nil {
			id = request.Session.ID()
		}
		call := s.newCall(request, id, broker.KindTool, plan.Name, nil)
		call.Binding = broker.BindingMeta{Name: plan.Name, Access: broker.AccessRead}
		// The output carries every step's data, so it is held to the
		// strictest step obligations, and never looser than "strict".
		trace.mu.Lock()
		call.Decision.Obligations = tighten(trace.obligations, broker.Obligations{RedactProfile: broker.RedactStrict})
		stepInjection, stepRedactions := slices.Clone(trace.injection), trace.redactions
		trace.mu.Unlock()
		result, err := s.CompositeEgress(ctx, call, &broker.Result{Data: map[string]any{"result": output}})
		if err != nil {
			return explainedError(broker.Explain(call, err))
		}
		for _, signal := range stepInjection {
			if !slices.Contains(call.Injection, signal) {
				call.Injection = append(call.Injection, signal)
			}
		}
		if len(call.Injection) > 0 && call.Decision.Obligations.BlockPromptInjection {
			return toolError("composite output withheld: a step returned text that looks like instructions to the model")
		}
		result.RedactionsApplied += stepRedactions
		return toolResult(result)
	}
	encoded, _ := json.Marshal(output)
	if len(encoded) > 65536 {
		return toolError("composite output exceeds budget; narrow the inputs")
	}
	return jsonToolResult(map[string]any{"result": output}, false)
}

func (s *Server) runCompositeStep(
	ctx context.Context,
	cancel context.CancelFunc,
	request *mcp.CallToolRequest,
	step protocol.CompositeStep,
	input map[string]any,
	signals map[string]chan struct{},
	semaphore chan struct{},
	mu *sync.Mutex,
	results, failures map[string]any,
) {
	fail := func(msg any) {
		mu.Lock()
		failures[step.ID] = msg
		mu.Unlock()
		cancel()
	}
	for _, dep := range step.DependsOn {
		signal, ok := signals[dep]
		if !ok {
			fail("unknown dependency")
			return
		}
		select {
		case <-signal:
		case <-ctx.Done():
			return
		}
	}
	select {
	case semaphore <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-semaphore }()
	if ctx.Err() != nil {
		return
	}
	mu.Lock()
	template := step.Arguments
	if template == nil {
		template = map[string]any{}
	}
	args, renderErr := render(template, map[string]any{"input": input, "steps": results})
	mu.Unlock()
	if renderErr != nil {
		fail("invalid step reference")
		return
	}
	encoded, marshalErr := json.Marshal(args)
	if marshalErr != nil {
		fail("invalid step arguments")
		return
	}
	child := *request
	params := *request.Params
	params.Name = step.Tool
	params.Arguments = encoded
	child.Params = &params
	result, callErr := s.callTool(ctx, &child)
	mu.Lock()
	defer mu.Unlock()
	if callErr != nil || result == nil || result.IsError {
		failure := any("step failed; inspect arguments and tool permissions")
		if result != nil && result.StructuredContent != nil {
			failure = result.StructuredContent
		}
		failures[step.ID] = failure
		cancel()
		return
	}
	results[step.ID] = normalizeStepResult(result)
}

func normalizeStepResult(result *mcp.CallToolResult) any {
	if result.StructuredContent != nil {
		var data any
		encoded, _ := json.Marshal(result.StructuredContent)
		_ = json.Unmarshal(encoded, &data)
		return data
	}
	if len(result.Content) >= 1 {
		if tc, ok := result.Content[0].(*mcp.TextContent); ok {
			var parsed any
			if json.Unmarshal([]byte(tc.Text), &parsed) == nil {
				return parsed
			}
			return tc.Text
		}
	}
	var data any
	encoded, _ := json.Marshal(result.Content)
	_ = json.Unmarshal(encoded, &data)
	return data
}

func jsonToolResult(data map[string]any, failed bool) *mcp.CallToolResult {
	raw, _ := json.Marshal(data)
	return &mcp.CallToolResult{IsError: failed, StructuredContent: data, Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}
}
