package exports

import (
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"

	"airlock/internal/broker"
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

// lockedSchema returns a copy of schema in which every locked argument is a
// declared property carrying const, after checking that the locked value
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
			check, err := resolveSchema(
				name,
				map[string]any{"type": "object", "properties": map[string]any{key: original}},
			)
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
