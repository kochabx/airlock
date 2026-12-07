package ingress

import "unicode/utf8"

// compactSchema copies a public schema without changing validation keywords.
func compactSchema(value any) any {
	switch value := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(value))
		for key, item := range value {
			if key == "examples" {
				continue
			}
			if key == "description" {
				if description, ok := item.(string); ok && utf8.RuneCountInString(description) > 512 {
					item = string([]rune(description)[:512]) + "…"
				}
			}
			// Property names are user schema data, including names such as examples.
			switch key {
			case "properties", "patternProperties", "dependentSchemas", "$defs", "definitions":
				if entries, ok := item.(map[string]any); ok {
					copied := make(map[string]any, len(entries))
					for name, schema := range entries {
						copied[name] = compactSchema(schema)
					}
					out[key] = copied
					continue
				}
			}
			switch key {
			case "items", "prefixItems", "additionalProperties", "allOf", "anyOf", "oneOf", "not",
				"if", "then", "else", "contains", "unevaluatedProperties", "unevaluatedItems",
				"propertyNames", "contentSchema":
				out[key] = compactSchema(item)
			default:
				out[key] = item
			}
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = compactSchema(item)
		}
		return out
	default:
		return value
	}
}

func shortDescription(text string) string {
	if utf8.RuneCountInString(text) > 512 {
		return string([]rune(text)[:512]) + "…"
	}
	return text
}
