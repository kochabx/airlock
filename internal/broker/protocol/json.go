package protocol

import "maps"

// CloneJSON copies arrays and maps in a decoded JSON value.
func CloneJSON(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := maps.Clone(val)
		for k, item := range out {
			out[k] = CloneJSON(item)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = CloneJSON(item)
		}
		return out
	}
	return v
}

// ScrubJSONValue governs the strings in a decoded JSON document. Keep
// identifies protocol fields that a recursive text fallback must preserve.
func ScrubJSONValue(ts TextScrubber, v any, keep func(string) bool) (any, int, []string, bool) {
	switch v.(type) {
	case map[string]any, []any:
		if structured, ok := ts.(ValueScrubber); ok {
			return structured.ScrubValue(v)
		}
	}

	switch val := v.(type) {
	case string:
		res := ts.Scrub(val)
		return res.Text, res.Redacted, res.Injection, res.Blocked
	case map[string]any:
		out := make(map[string]any, len(val))
		totalRed := 0
		var allSig []string
		for k, item := range val {
			if keep != nil && keep(k) {
				out[k] = item
				continue
			}
			sub, red, sig, blocked := ScrubJSONValue(ts, item, keep)
			totalRed += red
			allSig = append(allSig, sig...)
			if blocked {
				return nil, totalRed, allSig, blocked
			}
			out[k] = sub
		}
		return out, totalRed, allSig, false
	case []any:
		out := make([]any, len(val))
		totalRed := 0
		var allSig []string
		for i, item := range val {
			sub, red, sig, blocked := ScrubJSONValue(ts, item, keep)
			totalRed += red
			allSig = append(allSig, sig...)
			if blocked {
				return nil, totalRed, allSig, blocked
			}
			out[i] = sub
		}
		return out, totalRed, allSig, false
	default:
		return v, 0, nil, false
	}
}
