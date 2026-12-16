package connector

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *MCP) ListTools(ctx context.Context) (map[string]bool, error) {
	session, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			return nil, err
		}
		names[tool.Name] = true
	}
	return names, nil
}

func (s *MCP) ListDescriptors(ctx context.Context) ([]broker.Descriptor, error) {
	session, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	_, descriptors, err := s.readTools(ctx, session, true)
	return descriptors, err
}

func (s *MCP) Call(ctx context.Context, name string, args map[string]any) (result *mcp.CallToolResult, err error) {
	err = s.guarded(ctx, func(session *mcp.ClientSession) error {
		result, err = s.callTool(ctx, session, name, args)
		return err
	})
	return result, err
}

func (s *MCP) callTool(
	ctx context.Context, session *mcp.ClientSession, name string, args map[string]any,
) (*mcp.CallToolResult, error) {
	if expected := s.currentPins()[name]; expected != "" {
		if _, paused := s.paused.Load(name); paused {
			return nil, ErrSchemaDrift
		}
		if err := s.verify(ctx, session, false); err != nil {
			if s.upstreamPaused.Load() {
				return nil, ErrSchemaDrift
			}
			return nil, err
		}
		if _, paused := s.paused.Load(name); paused {
			return nil, ErrSchemaDrift
		}
	}
	params := &mcp.CallToolParams{Name: name, Arguments: args}
	if report := protocol.ProgressFrom(ctx); report != nil {
		// A gateway-chosen token: the caller's token never reaches the
		// downstream, and one server cannot address another call's progress.
		token := fmt.Sprintf("airlock-%d", s.progressSeq.Add(1))
		relay := newProgressRelay(report)
		s.progress.Store(token, relay)
		// The SDK delivers a response before it has run the handlers of
		// notifications that arrived ahead of it, so the token stays valid
		// briefly after the call to relay those last updates.
		defer time.AfterFunc(progressGrace, func() {
			s.progress.Delete(token)
			relay.close()
		})
		params.SetProgressToken(token)
	}
	defer s.withOpenAPILease(ctx, params)()
	result, err := session.CallTool(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("MCP backend call: %w", s.rpcFailed(session, err))
	}
	return result, nil
}

// Invoke serves a read call through the downstream MCP server.
func (s *MCP) Invoke(ctx context.Context, call *broker.Call, lease broker.SecretLease) (*broker.Result, error) {
	if err := s.openAPIReadGuard(call); err != nil {
		return nil, err
	}
	ctx, err := s.withLease(ctx, lease)
	if err != nil {
		return nil, err
	}
	return s.forward(ctx, call)
}

// Execute runs an authorized write plan by calling the downstream MCP tool.
func (s *MCP) Execute(ctx context.Context, call *broker.Call, lease broker.SecretLease) (*broker.Result, error) {
	ctx, err := s.withLease(ctx, lease)
	if err != nil {
		return nil, err
	}
	result, err := s.forward(ctx, call)
	if err == nil {
		result.Outcome = "submitted"
		call.ExecutionID = executionID(result)
	}
	return result, err
}

var _ broker.DryRunner = (*MCP)(nil)

// progressGrace is how long progress for a finished call is still relayed.
const progressGrace = 2 * time.Second

// ErrNoDryRun means the binding declares no way to preview a change.
var ErrNoDryRun = errors.New("this MCP write tool declares no dryRunTool or dryRunArgs")

// DryRun previews a write by calling dryRunTool (or the tool itself) with
// the call's arguments merged with dryRunArgs, for example {"dryRun": "All"}.
func (s *MCP) DryRun(ctx context.Context, call *broker.Call, lease broker.SecretLease) (string, error) {
	b := call.Binding
	if b.DryRunTool == "" && len(b.DryRunArgs) == 0 {
		return "", ErrNoDryRun
	}
	tool := b.DryRunTool
	if tool == "" {
		tool = b.Downstream
	}
	args := maps.Clone(b.DownstreamArgs(call.Args))
	if args == nil {
		args = map[string]any{}
	}
	maps.Copy(args, b.DryRunArgs)
	ctx, err := s.withLease(ctx, lease)
	if err != nil {
		return "", err
	}
	response, err := s.Call(ctx, tool, args)
	if err != nil || response == nil || response.IsError {
		return "", &broker.Rejection{Outcome: broker.OutcomeDownstreamError, Message: "dry run failed", Err: err}
	}
	return resultText(response), nil
}

// StatusVia asks a downstream status tool how an execution ended. It maps
// the reply to "succeeded", "failed" or "running".
func (s *MCP) StatusVia(ctx context.Context, tool, executionID string) (string, error) {
	response, err := s.Call(ctx, tool, map[string]any{"executionId": executionID})
	if err != nil || response == nil || response.IsError {
		return "", fmt.Errorf("status tool %s failed: %w", tool, err)
	}
	state := ""
	if data, ok := response.StructuredContent.(map[string]any); ok {
		state, _ = data["state"].(string)
		if state == "" {
			state, _ = data["status"].(string)
		}
	}
	if state == "" {
		state = resultText(response)
	}
	switch state = strings.ToLower(strings.TrimSpace(state)); {
	case slices.Contains([]string{"succeeded", "success", "successful", "completed", "complete", "done"}, state):
		return "succeeded", nil
	case slices.Contains([]string{"failed", "failure", "error", "canceled", "cancelled"}, state):
		return "failed", nil
	}
	return "running", nil
}

// executionID takes the downstream's own identifier for an execution from
// its structured result, when it reports one.
func executionID(result *broker.Result) string {
	data, ok := result.Data.(map[string]any)
	if !ok {
		return ""
	}
	for _, key := range []string{"executionId", "jobId", "operationId", "id"} {
		switch v := data[key].(type) {
		case string:
			return v
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
	}
	return ""
}

func resultText(response *mcp.CallToolResult) string {
	var parts []string
	if response.StructuredContent != nil {
		if raw, err := json.Marshal(response.StructuredContent); err == nil {
			parts = append(parts, string(raw))
		}
	}
	for _, content := range response.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			parts = append(parts, text.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func (s *MCP) forward(ctx context.Context, call *broker.Call) (*broker.Result, error) {
	switch call.Kind {
	case broker.KindResource:
		return s.readResource(ctx, call)
	case broker.KindPrompt:
		return s.getPrompt(ctx, call)
	}
	response, err := s.Call(ctx, call.Binding.Downstream, call.Binding.DownstreamArgs(call.Args))
	if rej := pauseRejection(err, "tool"); rej != nil {
		return nil, rej
	}
	if err == nil && response != nil && response.IsError {
		// A tool error is meant for the caller to correct its call (wrong
		// source, bad argument); egress decides whether it may be shown.
		return nil, &broker.Rejection{
			Outcome: broker.OutcomeDownstreamError,
			Message: "downstream tool failed",
			Detail:  toolErrorText(response),
		}
	}
	if err != nil || response == nil {
		return nil, &broker.Rejection{
			Outcome: broker.OutcomeDownstreamError,
			Message: "downstream tool failed",
			Err:     err,
		}
	}
	result := &broker.Result{Data: response.StructuredContent}
	for _, content := range response.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			result.Content = append(result.Content, text.Text)
		}
	}
	return result, nil
}

func (s *MCP) readResource(ctx context.Context, call *broker.Call) (*broker.Result, error) {
	uri, _ := call.Args["uri"].(string)
	var response *mcp.ReadResourceResult
	err := s.guarded(ctx, func(session *mcp.ClientSession) (err error) {
		response, err = session.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
		return s.rpcFailed(session, err)
	})
	if err != nil {
		return nil, downstreamRejection(err, "resource")
	}
	result := &broker.Result{}
	for _, content := range response.Contents {
		if content.Text != "" {
			result.Content = append(result.Content, content.Text)
		}
	}
	return result, nil
}

func (s *MCP) getPrompt(ctx context.Context, call *broker.Call) (*broker.Result, error) {
	args := map[string]string{}
	for k, v := range call.Args {
		if text, ok := v.(string); ok {
			args[k] = text
		}
	}
	var response *mcp.GetPromptResult
	err := s.guarded(ctx, func(session *mcp.ClientSession) (err error) {
		response, err = session.GetPrompt(ctx, &mcp.GetPromptParams{Name: call.Binding.Downstream, Arguments: args})
		return s.rpcFailed(session, err)
	})
	if err != nil {
		return nil, downstreamRejection(err, "prompt")
	}
	result := &broker.Result{}
	for _, message := range response.Messages {
		if text, ok := message.Content.(*mcp.TextContent); ok {
			result.Content = append(result.Content, string(message.Role)+": "+text.Text)
		}
	}
	return result, nil
}

// Prompts lists downstream prompts with their arguments.
func (s *MCP) Prompts(ctx context.Context) (map[string]*mcp.Prompt, error) {
	session, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]*mcp.Prompt{}
	for prompt, err := range session.Prompts(ctx, nil) {
		if err != nil {
			return nil, err
		}
		out[prompt.Name] = prompt
	}
	return out, nil
}

// maxToolErrorText bounds the tool error text kept for egress. Egress
// scrubs it and then shortens it further for the caller.
const maxToolErrorText = 16 << 10

// toolErrorText joins the text parts of a tool error result.
func toolErrorText(response *mcp.CallToolResult) string {
	var parts []string
	for _, content := range response.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			parts = append(parts, text.Text)
		}
	}
	text := strings.Join(parts, " ")
	if len(text) > maxToolErrorText {
		// Drop the word the cut falls in, so no partial secret is kept.
		text = text[:max(strings.LastIndexFunc(text[:maxToolErrorText], unicode.IsSpace), 0)]
	}
	return text
}
