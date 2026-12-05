package exports

import (
	"encoding/json/v2"
	"fmt"
	"slices"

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
		if !b.Meta.Optimized {
			return fmt.Errorf("tool arguments failed schema validation")
		}
		properties, _ := b.InputSchema["properties"].(map[string]any)
		missing := []string{}
		switch required := b.InputSchema["required"].(type) {
		case []string:
			for _, key := range required {
				if _, ok := args[key]; !ok {
					missing = append(missing, key)
				}
			}
		case []any:
			for _, value := range required {
				if key, ok := value.(string); ok {
					if _, present := args[key]; !present {
						missing = append(missing, key)
					}
				}
			}
		}
		if len(missing) > 0 {
			slices.Sort(missing)
			return fmt.Errorf("missing required argument fields %q; supply values matching the input schema", missing)
		}
		if b.InputSchema["additionalProperties"] == false {
			unknown := []string{}
			for key := range args {
				if _, ok := properties[key]; !ok {
					unknown = append(unknown, key)
				}
			}
			if len(unknown) > 0 {
				return fmt.Errorf("undeclared arguments supplied; use only fields from the input schema")
			}
		}
		return fmt.Errorf("tool arguments failed schema validation; check field types, enum values and constraints against the input schema")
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
