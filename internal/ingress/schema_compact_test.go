package ingress

import (
	"strings"
	"testing"
)

func TestCompactSchemaPreservesValidationData(t *testing.T) {
	literal := map[string]any{"examples": []any{"must stay"}, "description": strings.Repeat("字", 600)}
	schema := map[string]any{
		"type": "object", "examples": []any{"remove"}, "description": strings.Repeat("字", 600),
		"const":      literal,
		"properties": map[string]any{"examples": map[string]any{"type": "string", "examples": []any{"remove"}}},
	}
	result := compactSchema(schema).(map[string]any)
	if _, ok := result["examples"]; ok {
		t.Fatal("examples retained")
	}
	if result["const"].(map[string]any)["examples"] == nil {
		t.Fatal("const validation changed")
	}
	if len([]rune(result["description"].(string))) != 513 {
		t.Fatal("description budget incorrect")
	}
	property := result["properties"].(map[string]any)["examples"].(map[string]any)
	if property["type"] != "string" {
		t.Fatal("property named examples removed")
	}
	if schema["examples"] == nil || len([]rune(schema["description"].(string))) != 600 {
		t.Fatal("original schema modified")
	}
}
