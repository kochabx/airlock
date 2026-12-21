package mcp

import (
	"context"
	"github.com/kochabx/airlock/internal/broker"
	"log/slog"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

type compositeParentKey struct{}

var agentCalls, _ = otel.Meter("airlock").Int64Counter(
	"airlock.agent.requests",
	metric.WithDescription("Agent tool calls handled by the gateway"),
)
var agentDuration, _ = otel.Meter("airlock/ingress").Float64Histogram("airlock.agent.duration", metric.WithUnit("ms"))

func (s *Server) callTool(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	ctx, span := otel.Tracer("airlock/ingress").Start(ctx, "mcp.gateway")
	defer span.End()
	started := time.Now()
	result, err := s.callToolInner(ctx, request)
	meta := request.Params.Name == ReadArtifactTool
	for _, plan := range s.compositePlans() {
		meta = meta || plan.Name == request.Params.Name
	}
	if meta && err == nil && result != nil && s.AuditMeta != nil {
		call := s.newCall(request, "", broker.KindTool, request.Params.Name, nil)
		call.Binding.Name = request.Params.Name
		outcome := broker.OutcomeSuccess
		if result.IsError {
			outcome = "error"
		}
		_, auditErr := s.AuditMeta(ctx, call, &broker.Result{Outcome: outcome})
		if auditErr != nil {
			return explainedError(broker.Explain(call, auditErr)), nil
		}
	}
	outcome := broker.OutcomeSuccess
	if err != nil || result == nil || result.IsError {
		outcome = "error"
	}
	source := "agent"
	if ctx.Value(compositeParentKey{}) != nil {
		source = "composite"
	}
	attrs := metric.WithAttributes(attribute.String("source", source), attribute.String("outcome", outcome))
	agentCalls.Add(ctx, 1, attrs)
	elapsed := float64(time.Since(started)) / float64(time.Millisecond)
	agentDuration.Record(ctx, elapsed, attrs)
	principal := s.sessionPrincipal(request)
	if principal.SessionID == "" && request.Session != nil {
		principal.SessionID = request.Session.ID()
	}
	logger := s.logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.DebugContext(
		ctx,
		"gateway tool completed",
		"tool",
		request.Params.Name,
		"session",
		activationKey(principal),
		"source",
		source,
		"outcome",
		outcome,
		"duration_ms",
		elapsed,
	)
	return result, err
}
