package exports

import (
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
)

// ApplyParamLocks enforces a binding's static argument locks. In reject
// mode a call that passes a different value is refused; in override mode the
// value is replaced. Omitted locked arguments are filled in either way, so
// everything after this point sees the effective arguments.
func ApplyParamLocks(meta broker.BindingMeta, args map[string]any) (map[string]any, error) {
	if len(meta.ParamLocks) == 0 {
		return args, nil
	}
	out := maps.Clone(args)
	if out == nil {
		out = map[string]any{}
	}
	for _, key := range slices.Sorted(maps.Keys(meta.ParamLocks)) {
		locked := meta.ParamLocks[key]
		if value, ok := out[key]; ok && !broker.SameValue(value, locked) &&
			meta.ParamLockMode != broker.ParamLockOverride {
			return nil, broker.Deny(
				broker.OutcomeRejected,
				"param_locked",
				fmt.Sprintf("argument %q is locked to %s", key, describe(locked)),
			)
		}
		out[key] = locked
	}
	return out, nil
}

func describe(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return "a fixed value"
	}
	return string(raw)
}

// lockedSchema returns the schema calls are validated against: every locked
// argument is a declared property carrying const, after checking that the locked value
// satisfies the property's own schema.
func lockedSchema(name string, schema map[string]any, locks map[string]any) (map[string]any, error) {
	out := maps.Clone(schema)
	properties, _ := schema["properties"].(map[string]any)
	properties = maps.Clone(properties)
	if properties == nil {
		properties = map[string]any{}
	}
	for _, key := range slices.Sorted(maps.Keys(locks)) {
		value := locks[key]
		original, declared := properties[key].(map[string]any)
		if !declared && schema["additionalProperties"] == false {
			return nil, fmt.Errorf("tool %q: paramLocks.%s is not an argument of the tool", name, key)
		}
		if declared {
			// The property may $ref shared definitions; they resolve against
			// the tool schema's own $defs.
			wrapper := map[string]any{"type": "object", "properties": map[string]any{key: original}}
			for _, defs := range []string{"$defs", "definitions"} {
				if d, ok := schema[defs]; ok {
					wrapper[defs] = d
				}
			}
			check, err := resolveSchema(name, wrapper)
			if err != nil {
				return nil, err
			}
			if err := check.Validate(map[string]any{key: value}); err != nil {
				return nil, fmt.Errorf(
					"tool %q: paramLocks.%s value %s does not satisfy the argument schema",
					name,
					key,
					describe(value),
				)
			}
		}
		property := maps.Clone(original)
		if property == nil {
			property = map[string]any{}
		}
		property["const"] = value
		delete(property, "default")
		properties[key] = property
	}
	out["properties"] = properties
	return out, nil
}

// lockReferenceKeywords may name a property outside properties and
// required; hiding a locked argument would leave such a reference dangling.
var lockReferenceKeywords = []string{
	"allOf", "anyOf", "oneOf", "not", "if", "then", "else",
	"dependentRequired", "dependentSchemas", "dependencies",
	"patternProperties", "propertyNames", "unevaluatedProperties",
}

// checkHideable refuses a lock that the schema mentions outside properties
// and required, since agents would see a schema naming a hidden argument.
func checkHideable(name string, schema map[string]any, locks map[string]any) error {
	for _, keyword := range lockReferenceKeywords {
		part, ok := schema[keyword]
		if !ok {
			continue
		}
		raw, err := json.Marshal(part)
		if err != nil {
			return fmt.Errorf("tool %q: %s: %w", name, keyword, err)
		}
		for _, key := range slices.Sorted(maps.Keys(locks)) {
			quoted, _ := json.Marshal(key)
			if strings.Contains(string(raw), string(quoted)) {
				return fmt.Errorf(
					"tool %q: paramLocks.%s is referenced by the schema's %s and cannot be hidden from agents",
					name, key, keyword,
				)
			}
		}
	}
	return nil
}

// hideLocked returns the schema agents see: locked arguments are removed
// from properties and required, since the gateway fills them in.
func hideLocked(schema map[string]any, locks map[string]any) map[string]any {
	out := maps.Clone(schema)
	if properties, ok := schema["properties"].(map[string]any); ok {
		properties = maps.Clone(properties)
		for key := range locks {
			delete(properties, key)
		}
		out["properties"] = properties
	}
	switch required := schema["required"].(type) {
	case []any:
		kept := slices.DeleteFunc(slices.Clone(required), func(v any) bool {
			key, _ := v.(string)
			_, locked := locks[key]
			return locked
		})
		out["required"] = kept
	case []string:
		out["required"] = slices.DeleteFunc(slices.Clone(required), func(key string) bool {
			_, locked := locks[key]
			return locked
		})
	}
	return out
}
