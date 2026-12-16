package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

const ReadArtifactTool = "read_artifact"

const (
	artifactReadOperation    = "read"
	artifactCountOperation   = "count"
	artifactInspectOperation = "inspect"
	artifactArrayPageRows    = 100
)

const artifactInstructions = `Tool results normally return their payload directly (inline). ` +
	`Only oversized results return an artifact handle {artifact_id, structure, next_step} instead of the payload. ` +
	`Always check for artifact_id before calling read_artifact; never call read_artifact on an inline response. ` +
	`When artifact_id is present, read it with read_artifact in the same MCP session using the pointers and totals in structure: ` +
	`operation "count" returns {total} for an array, "read" returns {data, total, offset, next_offset?} paging arrays or text, and "inspect" returns {total, structure} for keys and arrays under a pointer.`

const readArtifactDescription = `Read an oversized tool result that returned an artifact handle {artifact_id, structure, next_step}. Do not call this on inline tool results that already contain the payload directly. ` +
	`Use the exact artifact_id in the same MCP session and a pointer taken from the result's structure (arrays with counts, top-level keys, or total characters for text); "" is the root. ` +
	`Operation "count" returns {total} (the selected array length). "read" (the default) returns {data, total, offset, next_offset?} with the selected value or page in data, paging arrays with offset and limit and text by characters. ` +
	`"inspect" returns {total, structure} listing keys and arrays under the pointer. Pass next_offset as offset to continue; for the end of a log, use offset = total - N. ` +
	"An upstream continue token instead belongs to the original tool and retrieves its next page."

const (
	artifactNextStepJSON = `Call read_artifact with this artifact_id in the same MCP session using a pointer from structure. "read" returns {data, total, offset, next_offset?}; "count" returns {total}; "inspect" returns {total, structure}.`
	artifactNextStepText = `Call read_artifact with this artifact_id in the same MCP session and pointer "". "read" returns {data, total, offset, next_offset?} paged by characters; continue with next_offset, or read the end with offset = structure.total - N.`
)

func artifactStructureSchema() map[string]any {
	return map[string]any{
		"type":        "object",
		"description": "The value's shape: JSON type, length of an array or text, top-level keys and the largest arrays with their pointers.",
		"properties": map[string]any{
			"type":  map[string]any{"type": "string", "enum": []string{"object", "array", "string", "number", "boolean", "null"}},
			"total": map[string]any{"type": "integer", "minimum": 0},
			"keys":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"arrays": map[string]any{"type": "array", "items": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pointer": map[string]any{"type": "string"},
					"count":   map[string]any{"type": "integer", "minimum": 0},
				},
				"required":             []string{"pointer", "count"},
				"additionalProperties": false,
			}},
			"truncated": map[string]any{"type": "boolean"},
		},
		"required":             []string{"type"},
		"additionalProperties": false,
	}
}

func artifactOutputSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"total": map[string]any{
				"type": "integer", "minimum": 0,
				"description": "Array length for counts and array pages, character count for paged text, the array or text length for inspect, or 0 for an unpaged value.",
			},
			"data": map[string]any{
				"description": "The selected JSON value, or a page of items or text.",
			},
			"offset": map[string]any{
				"type": "integer", "minimum": 0,
				"description": "The requested offset, present when data is returned.",
			},
			"next_offset": map[string]any{
				"type": "integer", "minimum": 1,
				"description": "Use as offset to continue reading the same artifact array or text. Omitted when there is no next page.",
			},
			"structure": artifactStructureSchema(),
		},
		"required":             []string{"total"},
		"additionalProperties": false,
		"oneOf": []any{
			map[string]any{"title": "Array count", "maxProperties": 1},
			map[string]any{"title": "Read result", "required": []string{"data", "offset"}},
			map[string]any{"title": "Structure", "required": []string{"structure"}},
		},
		"if":   map[string]any{"required": []string{"next_offset"}},
		"then": map[string]any{"properties": map[string]any{"data": map[string]any{"type": []string{"array", "string"}}}},
	}
}

const (
	queryBudgetBytes               = 16 << 10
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

func artifactOwner(p broker.Principal) string {
	p.ConsoleURL = ""
	raw, _ := json.Marshal(p, json.Deterministic(true))
	return fmt.Sprintf("artifactowner:%x", sha256.Sum256(raw))
}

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

func (s *Server) queryArtifact(ctx context.Context, request *mcp.CallToolRequest) *mcp.CallToolResult {
	var in struct {
		ID        string `json:"artifact_id"`
		Pointer   string `json:"pointer"`
		Offset    int    `json:"offset"`
		Limit     int    `json:"limit"`
		Operation string `json:"operation"`
	}
	in.Operation = artifactReadOperation
	if err := json.Unmarshal(request.Params.Arguments, &in, json.RejectUnknownMembers(true)); err != nil {
		return toolError("invalid artifact query")
	}
	if in.ID == "" {
		return artifactToolError(broker.Explanation{
			Code:    "artifact_id_required",
			Message: "artifact_id is required.",
			Hint:    "Only call read_artifact when a tool response contains artifact_id. Inline responses already return the tool payload directly.",
		})
	}
	if len(in.ID) > 64 || in.Offset < 0 || in.Limit < 0 ||
		in.Limit > queryBudgetBytes ||
		len(in.Pointer) > 512 {
		return toolError("invalid artifact query")
	}
	switch in.Operation {
	case artifactReadOperation, artifactCountOperation, artifactInspectOperation:
	default:
		return toolError(`Invalid artifact operation. Use "read", "count" or "inspect".`)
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
		return unavailableArtifact()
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
	if in.Operation == artifactInspectOperation && in.Pointer == "" && index.Structure != nil {
		return artifactInspectResult(*index.Structure)
	}
	limit := min(in.Limit, artifactArrayPageRows)
	if limit == 0 {
		limit = 10
	}
	if indexed, ok := index.Arrays[in.Pointer]; ok && in.Operation != artifactInspectOperation {
		if in.Operation == artifactCountOperation {
			return artifactReadResult(map[string]any{"total": indexed.Count}, "")
		}
		rows, err := indexed.read(ctx, store.(artifactRangeStore), in.ID, owner, base, in.Offset, limit)
		if err != nil {
			return unavailableArtifact()
		}
		return artifactArrayResult(rows, indexed.Count, in.Offset, in.Pointer)
	}
	if base != 0 {
		raw, err := store.LoadArtifact(ctx, in.ID, owner)
		if err != nil || json.Unmarshal(raw, &a, broker.PreserveJSONNumbers) != nil {
			return unavailableArtifact()
		}
	}
	structure := func() artifactStructure {
		if index.Structure != nil {
			return *index.Structure
		}
		st, _ := artifactStructureOf(a.Data)
		return st
	}
	data, err := pointer(a.Data, in.Pointer)
	if err != nil {
		return artifactToolError(broker.Explanation{
			Code:    "artifact_invalid_pointer",
			Message: "Artifact pointer is unavailable.",
			Hint:    "Use a JSON Pointer that exists in the saved result." + structure().hint(),
		})
	}
	switch in.Operation {
	case artifactInspectOperation:
		st, ok := artifactStructureOf(data)
		if !ok {
			return toolError("artifact structure could not be read")
		}
		for i := range st.Arrays {
			st.Arrays[i].Pointer = in.Pointer + st.Arrays[i].Pointer
		}
		return artifactInspectResult(st)
	case artifactCountOperation:
		rows, ok := data.([]any)
		if !ok {
			return artifactToolError(broker.Explanation{
				Code:    "artifact_count_requires_array",
				Message: "The count operation requires an array.",
				Hint:    "Point to an array, or use the read operation." + structure().hint(),
			})
		}
		return artifactReadResult(map[string]any{"total": len(rows)}, "")
	}
	if text, ok := data.(string); ok {
		if in.Pointer != "" && in.Offset == 0 && in.Limit == 0 {
			if result := artifactReadResult(map[string]any{"data": text, "total": 0, "offset": 0}, ""); !result.IsError {
				return result
			}
		}
		return artifactTextResult(text, in.Offset, in.Limit)
	}
	if rows, ok := data.([]any); ok {
		total := len(rows)
		start := min(in.Offset, total)
		return artifactArrayResult(rows[start:min(start+limit, total)], total, in.Offset, in.Pointer)
	}
	hint := childPointerHint(data, in.Pointer)
	if in.Pointer == "" {
		hint += structure().hint()
	}
	return artifactReadResult(map[string]any{"data": data, "total": 0, "offset": in.Offset}, hint)
}

func childPointerHint(data any, path string) string {
	object, ok := data.(map[string]any)
	if !ok || len(object) == 0 {
		return ""
	}
	keys := slices.Sorted(maps.Keys(object))
	var b strings.Builder
	b.WriteString(" Pointers below this one:")
	for i, key := range keys {
		if i == 24 {
			fmt.Fprintf(&b, " and %d more", len(keys)-i)
			break
		}
		if i > 0 {
			b.WriteByte(',')
		}
		child := path + "/" + strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
		switch value := object[key].(type) {
		case []any:
			fmt.Fprintf(&b, " %q (array, %d items)", child, len(value))
		case map[string]any:
			fmt.Fprintf(&b, " %q (object)", child)
		case string:
			fmt.Fprintf(&b, " %q (text)", child)
		default:
			fmt.Fprintf(&b, " %q", child)
		}
	}
	b.WriteByte('.')
	return b.String()
}

func artifactTextResult(text string, offset, limit int) *mcp.CallToolResult {
	total := utf8.RuneCountInString(text)
	start := min(offset, total)
	rest := text
	for range start {
		_, size := utf8.DecodeRuneInString(rest)
		rest = rest[size:]
	}
	runes := min(total-start, queryBudgetBytes)
	if limit > 0 {
		runes = min(runes, limit)
	}
	ends := make([]int, 0, runes+1)
	for i := range rest {
		if len(ends) == runes+1 {
			break
		}
		ends = append(ends, i)
	}
	if len(ends) == runes {
		ends = append(ends, len(rest))
	}
	response := map[string]any{"total": total, "offset": offset}
	encode := func(n int) ([]byte, error) {
		response["data"] = rest[:ends[n]]
		if start+n < total {
			response["next_offset"] = start + n
		} else {
			delete(response, "next_offset")
		}
		return json.Marshal(response)
	}
	raw, err := encode(runes)
	if err != nil {
		return toolError("artifact response could not be encoded")
	}
	if len(raw) <= queryBudgetBytes {
		return encodedToolResult(response, raw)
	}
	fits := sort.Search(runes, func(i int) bool {
		candidate, err := encode(i + 1)
		return err != nil || len(candidate) > queryBudgetBytes
	})
	if fits > 0 {
		if raw, err := encode(fits); err == nil {
			return encodedToolResult(response, raw)
		}
	}
	return artifactToolError(broker.Explanation{
		Code:    "artifact_read_too_large",
		Message: "Artifact text page exceeds the query budget.",
		Hint:    "Read a narrower JSON Pointer.",
	})
}

func artifactInspectResult(st artifactStructure) *mcp.CallToolResult {
	response := map[string]any{"total": st.Total}
	raw, ok := fitStructure(st, func(st artifactStructure) ([]byte, bool) {
		response["structure"] = st
		raw, err := json.Marshal(response)
		return raw, err == nil && len(raw) <= queryBudgetBytes
	})
	if !ok {
		return toolError("artifact structure exceeds the query budget")
	}
	return encodedToolResult(response, raw)
}

func fitStructure(st artifactStructure, encode func(artifactStructure) ([]byte, bool)) ([]byte, bool) {
	for {
		if raw, ok := encode(st); ok {
			return raw, true
		}
		if len(st.Keys) == 0 && len(st.Arrays) == 0 {
			return nil, false
		}
		st.Keys = st.Keys[:len(st.Keys)/2]
		st.Arrays = st.Arrays[:len(st.Arrays)/2]
		st.Truncated = true
	}
}

func artifactArrayResult(rows []any, total, offset int, path string) *mcp.CallToolResult {
	response := map[string]any{"total": total, "offset": offset}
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
	return artifactToolError(broker.Explanation{
		Code:    "artifact_read_too_large",
		Message: "One array item exceeds the query budget.",
		Hint:    fmt.Sprintf("Select a field under JSON Pointer %q.", fmt.Sprintf("%s/%d", path, offset)),
	})
}

func artifactReadResult(response map[string]any, hint string) *mcp.CallToolResult {
	raw, err := json.Marshal(response)
	if err != nil {
		return toolError("artifact response could not be encoded")
	}
	if len(raw) > queryBudgetBytes {
		return artifactToolError(broker.Explanation{
			Code:    "artifact_read_too_large",
			Message: "Artifact read exceeds the query budget.",
			Hint:    "Select a narrower JSON Pointer or a smaller limit." + hint,
		})
	}
	return encodedToolResult(response, raw)
}

func artifactToolError(e broker.Explanation) *mcp.CallToolResult {
	result := explainedError(e)
	result.Content = []mcp.Content{&mcp.TextContent{Text: e.Message + " " + e.Hint}}
	return result
}

func unavailableArtifact() *mcp.CallToolResult {
	return artifactToolError(broker.Explanation{
		Code: "artifact_unavailable", Message: "Artifact expired or unavailable.",
		Hint: "Use the same MCP session and artifact_id. If the artifact is gone, rerun the original query.",
	})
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
