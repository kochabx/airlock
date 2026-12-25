package plugin

import "testing"

func TestPackCannotExposeUnlistedTool(t *testing.T) {
	var p Loaded
	p.Metadata.Name = "fixture"
	p.Metadata.Kind = "Pack"
	p.Spec.Tools = []PackTool{{Name: "fixture.read", InputSchema: map[string]any{"required": []string{"namespace"}}}}
	if _, _, err := Overlay(nil, nil, []Loaded{p}); err == nil {
		t.Fatal("pack exposed a tool absent from exports.yaml")
	}
	tools := []ToolRef{{Name: "fixture.read", InputSchema: map[string]any{"type": "object", "additionalProperties": false}}}
	_, tools, err := Overlay(nil, tools, []Loaded{p})
	if err != nil {
		t.Fatal(err)
	}
	schema := tools[0].InputSchema
	if schema["additionalProperties"] != false || len(schema["allOf"].([]any)) != 1 {
		t.Fatal("base schema was not preserved")
	}
}
