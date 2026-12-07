package ingress

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const QueryArtifactTool = "gateway.query_artifact"

// queryBudgetBytes caps one gateway.query_artifact read.
const queryBudgetBytes = 6 << 10

type artifact struct {
	Arguments []byte    `json:"arguments"`
	Owner     string    `json:"owner"`
	Version   string    `json:"version"`
	Tool      string    `json:"tool"`
	Data      any       `json:"data"`
	Expires   time.Time `json:"expires"`
}

var outputBytes, _ = otel.Meter("airlock").Int64Histogram(
	"airlock.response.bytes",
	metric.WithUnit("By"),
	metric.WithDescription("Tool response size before and after artifact shaping"),
)

// artifactOwner identifies who may read an artifact back: the principal
// without the presentation-only console URL.
func artifactOwner(p broker.Principal) string {
	p.ConsoleURL = ""
	raw, _ := json.Marshal(p, json.Deterministic(true))
	return fmt.Sprintf("artifactowner:%x", sha256.Sum256(raw))
}

// artifactVersion moves with the policy, the listed catalog and the
// optimization settings; all three digests are computed when they change.
func (s *Server) artifactVersion() string {
	version := ""
	if s.SecurityVersion != nil {
		version = s.SecurityVersion()
	}
	listing := ""
	if l := s.listing.Load(); l != nil {
		listing = l.version
	}
	return version + "\x00" + listing + "\x00" + s.settings().version
}
func (s *Server) saveArtifact(ctx context.Context, p broker.Principal, tool string, arguments []byte, data any) (string, bool) {
	if p.EphemeralSession || p.SessionID == "" {
		return "", false
	}
	id := uuid.NewV7().String()
	a := artifact{
		Arguments: arguments,
		Owner:     artifactOwner(p),
		Version:   s.artifactVersion(),
		Tool:      tool,
		Data:      data,
		Expires:   time.Now().Add(broker.ArtifactTTL),
	}
	raw, err := json.Marshal(a)
	if err != nil || len(raw) > 1<<20 {
		return "", false
	}
	if err := s.sessions().SaveArtifact(ctx, id, a.Owner, raw); err != nil {
		return "", false
	}
	return id, true
}

func (s *Server) queryArtifact(ctx context.Context, request *mcp.CallToolRequest) *mcp.CallToolResult {
	var in struct {
		ID      string `json:"artifact_id"`
		Pointer string `json:"pointer"`
		Offset  int    `json:"offset"`
		Limit   int    `json:"limit"`
	}
	if json.Unmarshal(request.Params.Arguments, &in, json.RejectUnknownMembers(true)) != nil ||
		len(in.ID) > 64 || in.ID == "" || in.Offset < 0 || in.Limit < 0 ||
		in.Limit > 100 ||
		len(in.Pointer) > 512 {
		return toolError("invalid artifact query")
	}
	p := s.sessionPrincipal(request)
	if p.SessionID == "" && request.Session != nil {
		p.SessionID = request.Session.ID()
	}
	var a artifact
	if raw, err := s.sessions().LoadArtifact(ctx, in.ID, artifactOwner(p)); err != nil || json.Unmarshal(raw, &a) != nil {
		return toolError("artifact expired or unavailable")
	}
	if p.EphemeralSession || a.Owner != artifactOwner(p) || time.Now().After(a.Expires) || a.Version != s.artifactVersion() {
		return toolError("artifact expired or unavailable")
	}
	if _, err := s.current().Resolve(ctx, p, broker.KindTool, a.Tool); err != nil {
		return toolError("artifact unavailable")
	}
	if s.ArtifactAuthorize != nil {
		call := s.newCall(request, p.SessionID, broker.KindTool, a.Tool, a.Arguments)
		if err := s.ArtifactAuthorize(ctx, call); err != nil {
			return explainedError(broker.Explain(call, err))
		}
	}
	data, err := pointer(a.Data, in.Pointer)
	if err != nil {
		return toolError("artifact pointer unavailable")
	}
	total := 0
	if text, ok := data.(string); ok {
		runes := []rune(text)
		total = len(runes)
		limit := in.Limit
		if limit == 0 {
			limit = 100
		}
		start := min(in.Offset, total)
		data = string(runes[start:min(start+limit, total)])
	}
	if rows, ok := data.([]any); ok {
		total = len(rows)
		limit := in.Limit
		if limit == 0 {
			limit = 10
		}
		start := min(in.Offset, total)
		data = rows[start:min(start+limit, total)]
	}
	raw, _ := json.Marshal(data)
	if len(raw) > queryBudgetBytes {
		return toolError("result exceeds query budget; select a narrower pointer or smaller limit")
	}
	return jsonToolResult(map[string]any{"data": data, "total": total, "offset": in.Offset}, false)
}

// shapeResult sees only results that already passed the full egress pipeline.
func (s *Server) shapeResult(
	ctx context.Context,
	request *mcp.CallToolRequest,
	name string,
	result *broker.Result,
) *mcp.CallToolResult {
	if result == nil || result.Data == nil {
		return toolResult(result)
	}
	envelope, ok := result.Data.(map[string]any)
	if !ok || envelope["kind"] != "untrusted_tool_output" {
		return toolResult(result)
	}
	text, ok := envelope["data"].(string)
	if !ok {
		return toolResult(result)
	}
	var data any
	if json.Unmarshal([]byte(text), &data) != nil {
		data = text
	}
	outputBytes.Record(ctx, int64(len(text)), metric.WithAttributes(attribute.String("phase", "original")))
	// Projection is applied to the sanitized object, preserving the egress envelope.
	fields := s.projectionFields(name)
	if len(fields) > 0 {
		projected, ok := projectFields(data, fields)
		if !ok {
			return toolResult(result)
		}
		data = projected
	}
	encoded, _ := json.Marshal(data)
	limit := s.arrayLimit(name)
	rows, isArray := data.([]any)
	trimArray := isArray && limit > 0 && len(rows) > limit
	spill := s.artifactsEnabled() && len(encoded) > s.artifactThreshold()
	if !spill && len(fields) == 0 && !trimArray {
		outputBytes.Record(ctx, int64(len(encoded)), metric.WithAttributes(attribute.String("phase", "returned")))
		return toolResult(result)
	}
	out := map[string]any{}
	maps.Copy(out, envelope)
	if trimArray && !spill {
		out["totalItems"] = len(rows)
		out["truncated"] = true
		encoded, _ = json.Marshal(rows[:limit])
	}
	if spill {
		encoded = s.spillArtifactSummary(ctx, request, name, data, limit)
		out["truncated"] = true
	}
	out["data"] = string(encoded)
	outputBytes.Record(ctx, int64(len(encoded)), metric.WithAttributes(attribute.String("phase", "returned")))
	return jsonToolResult(out, false)
}

func projectFields(data any, fields []string) (any, bool) {
	object, ok := data.(map[string]any)
	if !ok {
		return nil, false
	}
	projected := make(map[string]any, len(fields))
	for _, field := range fields {
		if value, ok := object[field]; ok {
			projected[field] = value
		}
	}
	return projected, true
}

func (s *Server) spillArtifactSummary(ctx context.Context, request *mcp.CallToolRequest, name string, data any, limit int) []byte {
	p := s.sessionPrincipal(request)
	if p.SessionID == "" && request.Session != nil {
		p.SessionID = request.Session.ID()
	}
	arguments := []byte(request.Params.Arguments)
	if request.Params.Name == CallToolTool {
		_, arguments, _ = unwrapCall(arguments)
	}
	id, saved := s.saveArtifact(ctx, p, name, arguments, data)
	preview, total := buildArtifactPreview(data, limit)
	summary := map[string]any{"preview": preview, "total": total, "truncated": true}
	if saved {
		summary["artifact_id"] = id
	} else {
		summary["hint"] = "temporary result unavailable; narrow the original query"
	}
	encoded, _ := json.Marshal(summary)
	return encoded
}

func buildArtifactPreview(data any, limit int) (any, int) {
	switch v := data.(type) {
	case string:
		runes := []rune(v)
		return string(runes[:min(512, len(runes))]), len(runes)
	case []any:
		preview := previewArray(v, limit)
		if preview == nil && len(v) > 0 {
			if object, ok := v[0].(map[string]any); ok {
				preview = []any{previewObject(object)}
			}
		}
		return preview, len(v)
	case map[string]any:
		return previewObject(v), len(v)
	default:
		return nil, 0
	}
}

func previewArray(rows []any, limit int) any {
	count := min(5, len(rows))
	if limit > 0 {
		count = min(count, limit)
	}
	for count > 0 {
		candidate, _ := json.Marshal(rows[:count])
		if len(candidate) <= 4096 {
			return rows[:count]
		}
		count--
	}
	return nil
}

func previewObject(object map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range slices.Sorted(maps.Keys(object)) {
		if len(out) >= 5 {
			break
		}
		if len(key) > 128 {
			continue
		}
		value := object[key]
		raw, err := json.Marshal(value)
		if err != nil || len(raw) > 512 {
			value = map[string]any{"truncated": true}
		}
		out[key] = value
	}
	return out
}
