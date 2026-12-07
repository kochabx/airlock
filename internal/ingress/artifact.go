package ingress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"maps"
	"strings"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const ReadArtifactTool = "read_artifact"

// queryBudgetBytes caps one read_artifact read.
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
	if err != nil || len(raw) > broker.MaxArtifactBytes {
		return "", false
	}
	if err := s.sessions().SaveArtifact(ctx, id, a.Owner, raw); err != nil {
		return "", false
	}
	return id, true
}

func (s *Server) queryArtifact(ctx context.Context, request *mcp.CallToolRequest) *mcp.CallToolResult {
	var in struct {
		ID        string `json:"artifact_id"`
		Pointer   string `json:"pointer"`
		Offset    int    `json:"offset"`
		Limit     int    `json:"limit"`
		CountOnly bool   `json:"count_only"`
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
	if raw, err := s.sessions().LoadArtifact(ctx, in.ID, artifactOwner(p)); err != nil || json.Unmarshal(raw, &a, broker.PreserveJSONNumbers) != nil {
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
	if in.CountOnly {
		rows, ok := data.([]any)
		if !ok {
			return toolError("count_only requires an array")
		}
		return jsonToolResult(map[string]any{"total": len(rows)}, false)
	}
	total := 0
	if text, ok := data.(string); ok && (in.Pointer == "" || in.Offset > 0 || in.Limit > 0) {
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

// shapeResult only receives results that passed egress inspection.
func (s *Server) shapeResult(ctx context.Context, request *mcp.CallToolRequest, name string, result *broker.Result) *mcp.CallToolResult {
	if result == nil {
		return toolError("tool returned no result")
	}
	envelope, ok := result.Data.(map[string]any)
	if !ok || envelope["kind"] != "untrusted_tool_output" {
		return toolResult(result)
	}
	data, ok := envelope["data"].(string)
	if !ok {
		return toolResult(result)
	}
	out := maps.Clone(envelope)
	out["delivery"] = "inline"
	var value any = data
	truncated := envelope["truncated"] == true
	trimmed := strings.TrimSpace(data)
	looksLikeJSON := strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
	if !truncated && (result.JSONBudget != nil || looksLikeJSON) {
		var decoded any
		if err := json.Unmarshal([]byte(data), &decoded, broker.PreserveJSONNumbers); err == nil {
			value = decoded
		} else if result.JSONBudget != nil {
			return toolError("processed JSON result is invalid")
		}
	}
	out["data"] = value

	canStore := s.artifactsEnabled()
	exceedsThreshold := canStore && !truncated && len(data) > s.artifactThreshold()
	outputBytes.Record(ctx, int64(len(data)), metric.WithAttributes(attribute.String("phase", "original")))
	if !exceedsThreshold && fitsInlineBudget(result.JSONBudget, value) {
		outputBytes.Record(ctx, int64(len(data)), metric.WithAttributes(attribute.String("phase", "returned")))
		return jsonToolResult(out, false)
	}
	if !canStore {
		return toolError("JSON result exceeds inline budget; narrow the query")
	}

	p := s.sessionPrincipal(request)
	if p.SessionID == "" && request.Session != nil {
		p.SessionID = request.Session.ID()
	}
	arguments := []byte(request.Params.Arguments)
	if request.Params.Name == CallToolTool {
		_, arguments, _ = unwrapCall(arguments)
	}
	delete(out, "data")
	out["delivery"] = "reference"
	// Check the reference before allocating storage. UUIDv7 IDs are 36 bytes.
	out["artifact_id"] = "00000000-0000-0000-0000-000000000000"
	if !fitsInlineBudget(result.JSONBudget, out) {
		return toolError("result reference exceeds inline budget; narrow the query")
	}
	id, saved := s.saveArtifact(ctx, p, name, arguments, value)
	if !saved {
		return toolError("temporary result unavailable; narrow the query")
	}
	out["artifact_id"] = id
	encoded, _ := json.Marshal(out)
	outputBytes.Record(ctx, int64(len(encoded)), metric.WithAttributes(attribute.String("phase", "returned")))
	return jsonToolResult(out, false)
}

func fitsInlineBudget(limits *broker.InlineBudget, payload any) bool {
	if limits == nil {
		return true
	}
	raw, err := json.Marshal(payload)
	return err == nil && len(raw) <= limits.MaxBytes && bytes.Count(raw, []byte{'\n'})+1 <= limits.MaxLines
}
