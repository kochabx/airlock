package exports

import (
	"encoding/json/v2"
	"fmt"

	"github.com/google/jsonschema-go/jsonschema"
)

// AllowsURI reports whether a resource binding permits reading uri.
func (b Binding) AllowsURI(uri string) bool {
	for _, pattern := range b.allow {
		if pattern.MatchString(uri) {
			return true
		}
	}
	return false
}

// Arguments decodes raw JSON arguments and validates them against the schema.
func (b Binding) Arguments(raw []byte) (map[string]any, error) {
	args, err := b.decode(raw)
	if err != nil {
		return nil, err
	}
	return args, b.Validate(args)
}

func (b Binding) decode(raw []byte) (map[string]any, error) {
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	var args map[string]any
	if err := json.Unmarshal(raw, &args); err != nil || args == nil {
		return nil, fmt.Errorf("expected a JSON object")
	}
	return args, nil
}

func (b Binding) Validate(args map[string]any) error {
	if b.schema == nil {
		return nil
	}
	if err := b.schema.Validate(args); err != nil {
		return fmt.Errorf("tool arguments failed schema validation")
	}
	return nil
}

func resolveSchema(name string, input map[string]any) (*jsonschema.Resolved, error) {
	var schema jsonschema.Schema
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		return nil, fmt.Errorf("tool %s schema: %w", name, err)
	}
	if schema.Type != "object" {
		return nil, fmt.Errorf("tool %s must declare an object schema", name)
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return nil, fmt.Errorf("tool %s schema: %w", name, err)
	}
	return resolved, nil
}
