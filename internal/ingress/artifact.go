package ingress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"sort"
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

const artifactDeliveryHint = "If delivery is artifact, call read_artifact in the same MCP session with the returned artifact_id. If delivery is inline, read data directly."

const readArtifactDescription = "Read a temporary tool result in the same MCP session using the exact artifact_id returned by the original call. " +
	"Select a JSON pointer (for example /items), use count_only to count the selected array, or page it with offset and limit. " +
	"Pass next_offset as offset to continue reading this artifact. An upstream continue token instead belongs to the original tool and retrieves its next page."

const (
	// These caps apply to the encoded response body, including its metadata.
	queryBudgetBytes               = 6 << 10
	defaultToolResponseBudgetBytes = (1 << 20) + (4 << 10)
)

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
func (s *Server) saveArtifact(ctx context.Context, p broker.Principal, tool string, arguments []byte, data any) (string, error) {
	if p.EphemeralSession || p.SessionID == "" {
		return "", errors.New("temporary result requires an MCP session; reuse Mcp-Session-Id or X-Airlock-Session")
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
	if err != nil {
		return "", errors.New("temporary result could not be encoded")
	}
	if len(raw) > broker.MaxArtifactBytes {
		return "", errors.New("temporary result exceeds storage size limit; narrow the query")
	}
	if _, ok := s.sessions().(artifactRangeStore); ok {
		raw = encodeIndexedArtifact(raw, a)
	}
	if err := s.sessions().SaveArtifact(ctx, id, a.Owner, raw); err != nil {
		return "", errors.New("temporary result store unavailable")
	}
	return id, nil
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
	owner := artifactOwner(p)
	store := s.sessions()
	index, base, err := loadArtifactMetadata(ctx, store, in.ID, owner)
	a := index.Metadata
	if err != nil || p.EphemeralSession || a.Owner != owner || time.Now().After(a.Expires) || a.Version != s.artifactVersion() {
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
	limit := in.Limit
	if limit == 0 {
		limit = 10
	}
	if indexed, ok := index.Arrays[in.Pointer]; ok {
		if in.CountOnly {
			return artifactReadResult(map[string]any{"total": indexed.Count})
		}
		rows, err := indexed.read(ctx, store.(artifactRangeStore), in.ID, owner, base, in.Offset, limit)
		if err != nil {
			return toolError("artifact expired or unavailable")
		}
		return artifactArrayResult(rows, indexed.Count, in.Offset, in.Pointer)
	}
	if base != 0 {
		raw, err := store.LoadArtifact(ctx, in.ID, owner)
		if err != nil || json.Unmarshal(raw, &a, broker.PreserveJSONNumbers) != nil {
			return toolError("artifact expired or unavailable")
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
		return artifactReadResult(map[string]any{"total": len(rows)})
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
		start := min(in.Offset, total)
		return artifactArrayResult(rows[start:min(start+limit, total)], total, in.Offset, in.Pointer)
	}
	return artifactReadResult(map[string]any{"data": data, "total": total, "offset": in.Offset})
}

func artifactArrayResult(rows []any, total, offset int, path string) *mcp.CallToolResult {
	response := map[string]any{"total": total, "offset": offset}
	// The encoded size grows with the number of elements. Only the final
	// candidate can be smaller because it omits next_offset.
	encode := func(n int) ([]byte, error) {
		response["data"] = rows[:n]
		if n > 0 && offset+n < total {
			response["next_offset"] = offset + n
		} else {
			delete(response, "next_offset")
		}
		return json.Marshal(response)
	}
	raw, err := encode(len(rows))
	if err == nil && len(raw) <= queryBudgetBytes {
		return encodedToolResult(response, raw)
	}
	if err != nil {
		return toolError("artifact response could not be encoded")
	}
	// Search proper prefixes only. They all contain next_offset.
	firstTooLarge := sort.Search(max(0, len(rows)-1), func(i int) bool {
		candidate, err := encode(i + 1)
		return err != nil || len(candidate) > queryBudgetBytes
	})
	if firstTooLarge > 0 {
		raw, err := encode(firstTooLarge)
		if err == nil {
			return encodedToolResult(response, raw)
		}
	}
	return toolError(fmt.Sprintf("array item exceeds query budget; select a field under pointer %q", fmt.Sprintf("%s/%d", path, offset)))
}

func artifactReadResult(response map[string]any) *mcp.CallToolResult {
	raw, err := json.Marshal(response)
	if err != nil {
		return toolError("artifact response could not be encoded")
	}
	if len(raw) > queryBudgetBytes {
		return toolError("result exceeds query budget; select a narrower pointer or smaller limit")
	}
	return encodedToolResult(response, raw)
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
	var encodedJSON []byte
	truncated := envelope["truncated"] == true
	trimmed := strings.TrimSpace(data)
	looksLikeJSON := strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")
	if result.SanitizedJSON != nil {
		value = result.SanitizedJSON.Encoded
		encodedJSON = result.SanitizedJSON.Encoded
	} else if !truncated && (result.JSONBudget != nil || looksLikeJSON) {
		var decoded any
		if err := json.Unmarshal([]byte(data), &decoded, broker.PreserveJSONNumbers); err == nil {
			value = decoded
		} else if result.JSONBudget != nil {
			return toolError("processed JSON result is invalid")
		}
	}
	out["data"] = value

	settings := s.settings()
	responseBudget := settings.MaxResponseBytes
	if responseBudget <= 0 {
		responseBudget = defaultToolResponseBudgetBytes
	}
	canStore := settings.Artifacts
	exceedsThreshold := canStore && !truncated && len(data) > settings.artifactThreshold()
	outputBytes.Record(ctx, int64(len(data)), metric.WithAttributes(attribute.String("phase", "original")))
	if !exceedsThreshold && fitsInlineBudget(result.JSONBudget, encodedJSON, value) {
		encoded, err := json.Marshal(out)
		if err != nil {
			return toolError("tool response could not be encoded")
		}
		if len(encoded) <= responseBudget {
			if result.SanitizedJSON != nil {
				out["data"] = result.SanitizedJSON.Value
			}
			outputBytes.Record(ctx, int64(len(encoded)), metric.WithAttributes(attribute.String("phase", "returned")))
			return encodedToolResult(out, encoded)
		}
		if !canStore {
			return toolError("tool response exceeds response envelope budget; narrow the query")
		}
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
	out["delivery"] = "artifact"
	// Check the reference before allocating storage. UUIDv7 IDs are 36 bytes.
	out["artifact_id"] = "00000000-0000-0000-0000-000000000000"
	if encoded, err := json.Marshal(out); err != nil || len(encoded) > responseBudget {
		return toolError("artifact reference exceeds response budget")
	}
	id, err := s.saveArtifact(ctx, p, name, arguments, value)
	if err != nil {
		return toolError(err.Error())
	}
	out["artifact_id"] = id
	encoded, _ := json.Marshal(out)
	outputBytes.Record(ctx, int64(len(encoded)), metric.WithAttributes(attribute.String("phase", "returned")))
	return encodedToolResult(out, encoded)
}

func fitsInlineBudget(limits *broker.InlineBudget, encoded []byte, payload any) bool {
	if limits == nil {
		return true
	}
	if encoded == nil {
		var err error
		encoded, err = json.Marshal(payload)
		if err != nil {
			return false
		}
	}
	return len(encoded) <= limits.MaxBytes && bytes.Count(encoded, []byte{'\n'})+1 <= limits.MaxLines
}

func encodedToolResult(data map[string]any, encoded []byte) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		StructuredContent: data,
		Content:           []mcp.Content{&mcp.TextContent{Text: string(encoded)}},
	}
}
