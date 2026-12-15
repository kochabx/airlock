package exports

import (
	"strings"
	"testing"
)

func TestBindingValidateActionableErrors(t *testing.T) {
	schemaMap := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []any{"namespace", "name"},
		"properties": map[string]any{
			"namespace": map[string]any{"type": "string", "minLength": float64(1)},
			"name":      map[string]any{"type": "string", "minLength": float64(1)},
			"container": map[string]any{"type": "string", "minLength": float64(1)},
			"tail":      map[string]any{"type": "integer", "minimum": float64(1), "maximum": float64(500)},
			"previous":  map[string]any{"type": "boolean"},
			"level":     map[string]any{"type": "string", "enum": []any{"info", "warn", "error"}},
		},
	}
	resolved, err := resolveSchema("k8s.pods_log", schemaMap)
	if err != nil {
		t.Fatal(err)
	}
	b := Binding{InputSchema: schemaMap, schema: resolved}

	t.Run("range bound", func(t *testing.T) {
		err := b.Validate(map[string]any{"namespace": "monitoring", "name": "grafana", "tail": float64(1000000)})
		if err == nil {
			t.Fatal("expected range error")
		}
		msg := err.Error()
		if !strings.Contains(msg, "tail") || !strings.Contains(msg, "maximum") || !strings.Contains(msg, "500") {
			t.Fatalf("unexpected error message: %s", msg)
		}
	})

	t.Run("undeclared arguments", func(t *testing.T) {
		err := b.Validate(map[string]any{"namespace": "monitoring", "name": "grafana", "tailLines": float64(100)})
		if err == nil {
			t.Fatal("expected undeclared argument error")
		}
		if !strings.Contains(err.Error(), "tailLines") {
			t.Fatalf("unexpected error message: %s", err.Error())
		}
	})

	t.Run("wrong type", func(t *testing.T) {
		err := b.Validate(map[string]any{"namespace": "monitoring", "name": "grafana", "tail": "500"})
		if err == nil || !strings.Contains(err.Error(), "tail") || !strings.Contains(err.Error(), "integer") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("invalid enum", func(t *testing.T) {
		err := b.Validate(map[string]any{"namespace": "monitoring", "name": "grafana", "level": "debug"})
		if err == nil || !strings.Contains(err.Error(), "level") || !strings.Contains(err.Error(), "enum") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("minLength violation", func(t *testing.T) {
		err := b.Validate(map[string]any{"namespace": "", "name": "grafana"})
		if err == nil || !strings.Contains(err.Error(), "namespace") || !strings.Contains(err.Error(), "minLength") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("missing required", func(t *testing.T) {
		err := b.Validate(map[string]any{"namespace": "monitoring"})
		if err == nil || !strings.Contains(err.Error(), "name") || !strings.Contains(err.Error(), "required") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}
