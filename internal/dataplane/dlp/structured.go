package dlp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/kochabx/airlock/internal/dataplane/safeparse"
)

const maxDecodeBytes = 1 << 20

func childPath(parent, key string) string {
	if parent == "" {
		parent = "$"
	}
	for i := range len(key) {
		if !keyByte(key[i]) || key[i] == '.' {
			return parent + "[" + strconv.Quote(key) + "]"
		}
	}
	return parent + "." + key
}

func keyByte(c byte) bool {
	l := lowerByte(c)
	return l >= 'a' && l <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
}

// scanJSONContainer scans a balanced {...} or [...] starting at start,
// skipping JSON string literals. Returns (0, false) if unbalanced.
func scanJSONContainer(text string, start int) (int, bool) {
	if start >= len(text) || (text[start] != '{' && text[start] != '[') {
		return 0, false
	}
	depth := 0
	inString := false
	for i := start; i < len(text); i++ {
		c := text[i]
		if inString {
			if c == '\\' && i+1 < len(text) {
				i++
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}

var (
	pairStartTable = func() [256]bool {
		var t [256]bool
		for _, c := range []byte(" \t\r\n{,;\"'") {
			t[c] = true
		}
		return t
	}()
	containerEndTable = func() [256]bool {
		var t [256]bool
		for _, c := range []byte(" \t\r\n,}]\"'") {
			t[c] = true
		}
		return t
	}()
	scalarEndTable = func() [256]bool {
		var t [256]bool
		for _, c := range []byte(" \t\r\n,}\"'") {
			t[c] = true
		}
		return t
	}()
)

// walkPairs visits assignment values at token boundaries, preserving quotes.
func walkPairs(text string, visit func(string, int, int, bool)) {
	walkPairsFiltered(text, nil, visit)
}

// walkPairsFiltered is like walkPairs, but skips scanning balanced JSON
// containers when wantContainer returns false for the key.
func walkPairsFiltered(text string, wantContainer func(string) bool, visit func(string, int, int, bool)) {
	for i := 0; i < len(text); {
		if i > 0 && !pairStartTable[text[i-1]] {
			i++
			continue
		}
		start := i
		keyOpenQuote := i > 0 && text[i-1] == '"'
		for i < len(text) && keyByte(text[i]) {
			i++
		}
		if i == start {
			i++
			continue
		}
		key := text[start:i]
		keyQuoted := false
		if i < len(text) && (text[i] == '"' || text[i] == '\'') {
			keyQuoted = keyOpenQuote && text[i] == '"'
			i++
		}
		for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
			i++
		}
		if i == len(text) || text[i] != ':' && text[i] != '=' {
			continue
		}
		delimiter := text[i]
		i++
		for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
			i++
		}
		if i >= len(text) {
			break
		}
		if text[i] == '"' || text[i] == '\'' {
			quote := text[i]
			i++
			begin := i
			for i < len(text) && text[i] != quote {
				if text[i] == '\\' && i+1 < len(text) {
					i++
				}
				i++
			}
			visit(key, begin, i, false)
			if i < len(text) && text[i] == quote {
				i++
			}
			continue
		}
		if delimiter == ':' && strings.HasPrefix(text[i:], "//") {
			continue
		}
		if text[i] == '{' || text[i] == '[' {
			if wantContainer != nil && !wantContainer(key) {
				i++
				continue
			}
			end, ok := scanJSONContainer(text, i)
			if !ok {
				// Truncated container: do not redact a lone '{' or '[' as a scalar.
				i++
				continue
			}
			if end == len(text) || containerEndTable[text[end]] {
				visit(key, i, end, keyQuoted && delimiter == ':')
				// Advance by 1 so non-sensitive containers still have their inner pairs visited.
				i++
				continue
			}
		}
		begin := i
		for i < len(text) && !scalarEndTable[text[i]] {
			i++
		}
		visit(key, begin, i, keyQuoted && delimiter == ':')
	}
}

func (e *Engine) ScanDocument(text string, opts Options) (string, Report) {
	if !e.HasProfile(opts.Profile) {
		return "[redacted:withheld]", Report{Withheld: true}
	}
	text = strings.ToValidUTF8(text, "�")
	out, report := e.document(text, opts, e.depth, ScanContext{})
	if opts.SourceSpans {
		locateFindings(text, &report)
	}
	return out, report
}

func parseJSON(text string, out *any) bool {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	if decoder.Decode(out) != nil {
		return false
	}
	var trailing any
	return errors.Is(decoder.Decode(&trailing), io.EOF)
}

func (e *Engine) document(text string, opts Options, depth int, ctx ScanContext) (string, Report) {
	trimmed := strings.TrimSpace(text)
	if len(text) > maxDecodeBytes && looksStructured(text) {
		return "[redacted:withheld]", Report{Withheld: true}
	}
	var report Report
	if len(trimmed) <= maxDecodeBytes && (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) {
		var v any
		if parseJSON(trimmed, &v) {
			if !jsontext.Value(trimmed).IsValid() {
				return "[redacted:withheld]", Report{Withheld: true}
			}
			v = e.walk(v, "$", "", opts, depth, nil, &report)
			if report.Withheld {
				return "[redacted:withheld]", report
			}
			if report.Redactions == 0 {
				return text, report
			}
			if encoded, err := json.Marshal(v); err == nil {
				return string(encoded), report
			}
			return "[redacted:withheld]", Report{Withheld: true}
		}
	}
	if len(text) <= maxDecodeBytes && (strings.Contains(text, "\n") || strings.HasPrefix(trimmed, "{")) && looksStructured(text) {
		if output, r, ok := e.yamlStream(text, opts, depth); ok {
			return output, r
		}
		if declaresSecret(text) {
			return "[redacted:withheld]", Report{Withheld: true}
		}
	}
	return e.scanNestedText(text, ctx, opts, depth)
}

func (e *Engine) yamlStream(text string, opts Options, depth int) (string, Report, bool) {
	docs, err := safeparse.DecodeYAMLStream([]byte(text), safeparse.YAMLOptions{
		MaxBytes: maxDecodeBytes,
		MaxDocs:  safeparse.DefaultMaxYAMLDocs,
		MaxNodes: safeparse.DefaultMaxYAMLNodes,
		MaxDepth: safeparse.DefaultMaxYAMLDepth,
	})
	if err != nil {
		if errors.Is(err, safeparse.ErrTooLarge) ||
			errors.Is(err, safeparse.ErrTooManyDocs) ||
			errors.Is(err, safeparse.ErrTooManyNodes) ||
			errors.Is(err, safeparse.ErrTooDeep) {
			return "[redacted:withheld]", Report{Withheld: true}, true
		}
		return "", Report{}, false
	}
	for _, v := range docs {
		switch v.(type) {
		case map[string]any, map[any]any, []any:
		default:
			return "", Report{}, false
		}
	}
	if len(docs) == 0 {
		return "", Report{}, false
	}
	var report Report
	for i, v := range docs {
		docs[i] = e.walk(v, "$", "", opts, depth, nil, &report)
	}
	if report.Withheld {
		return "[redacted:withheld]", report, true
	}
	if report.Redactions == 0 {
		return text, report, true
	}
	var output bytes.Buffer
	writer := yaml.NewEncoder(&output)
	writer.SetIndent(2)
	for _, v := range docs {
		if writer.Encode(v) != nil {
			report.Withheld = true
			return "[redacted:withheld]", report, true
		}
	}
	if writer.Close() != nil {
		report.Withheld = true
		return "[redacted:withheld]", report, true
	}
	return strings.TrimRight(output.String(), "\n"), report, true
}

func (e *Engine) ScanValue(value any, opts Options) (any, Report) {
	if !e.HasProfile(opts.Profile) {
		return nil, Report{Withheld: true}
	}
	var report Report
	value = e.walk(value, "$", "", opts, e.depth, nil, &report)
	if report.Withheld {
		return nil, report
	}
	return value, report
}

func (e *Engine) walk(value any, path, key string, opts Options, depth int, inherited []Finding, report *Report) any {
	if report.Withheld {
		return nil
	}
	if text, ok := value.(string); ok {
		if opts.Normalize != nil {
			text = opts.Normalize(text)
		}
		value = strings.ToValidUTF8(text, "�")
		if e.allow.allows(path, key, text) {
			return value
		}
	} else if e.allow.allowsContext(path, key) {
		return value
	}
	var structural []Finding
	for _, rule := range inherited {
		if rule.Path == path {
			structural = append(structural, rule)
		}
	}
	for _, inspector := range e.nodes {
		structural = inspector.InspectNode(path, key, value, structural)
	}
	if _, ok := e.profile(opts).pathAction(path); ok && !e.disabled["path.policy"] {
		structural = append(structural, structuralFinding(path, "path.policy"))
	}
	out, descendants, done := e.applyStructuralFindings(value, path, opts, report, structural)
	if done {
		return out
	}
	switch v := value.(type) {
	case map[string]any:
		if result, changed := e.protectNode(v, path, key, opts, report); changed {
			return result
		}
		out := make(map[string]any, len(v))
		hasFindings := len(inherited) > 0 || len(descendants) > 0
		for k, item := range v {
			child := childPath(path, k)
			var cf []Finding
			if hasFindings {
				cf = childFindings(child, inherited, descendants)
			}
			out[k] = e.walk(item, child, k, opts, depth, cf, report)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			if name, ok := k.(string); ok {
				out[name] = item
			} else {
				out[scalarKey(k)] = item
			}
		}
		return e.walk(out, path, key, opts, depth, inherited, report)
	case []any:
		if result, changed := e.protectNode(v, path, key, opts, report); changed {
			return result
		}
		out := make([]any, len(v))
		hasFindings := len(inherited) > 0 || len(descendants) > 0
		for i, item := range v {
			child := path + "[" + strconv.Itoa(i) + "]"
			var cf []Finding
			if hasFindings {
				cf = childFindings(child, inherited, descendants)
			}
			out[i] = e.walk(item, child, "", opts, depth, cf, report)
		}
		return out
	case string:
		out, r := e.scanNestedText(v, ScanContext{Path: path, Key: key}, opts, depth)
		for i := range r.Findings {
			r.Findings[i].Start, r.Findings[i].End = -1, -1

		}
		report.Add(r)
		return out
	default:
		if value == nil {
			return value
		}
		if _, isBool := value.(bool); isBool {
			return value
		}
		out, changed := e.protectNode(v, path, key, opts, report)
		if changed {
			return out
		}
		return value
	}
}

func (e *Engine) applyStructuralFindings(
	value any, path string, opts Options, report *Report, structural []Finding,
) (any, []Finding, bool) {
	var descendants []Finding
	if len(structural) > 0 {
		for _, f := range structural {
			if f.Path != path {
				descendants = append(descendants, f)
				continue
			}
			if p, ok := e.profile(opts).action(f); ok && !e.disabled[f.RuleID] {
				if s, ok := value.(string); ok && isPlaceholder(s) {
					continue
				}
				report.record(f, p.Kind)
				if p.Kind == ActionAudit {
					continue
				}
				if p.Kind == ActionWithhold {
					return nil, descendants, true
				}
				s, _ := value.(string)
				return replacement(decision{f, p}, s, opts), descendants, true
			}
		}
	}
	return value, descendants, false
}

func childFindings(path string, lists ...[]Finding) []Finding {
	var out []Finding
	for _, list := range lists {
		for _, finding := range list {
			prefix, ok := strings.CutPrefix(finding.Path, path)
			if ok && (prefix == "" || prefix[0] == '.' || prefix[0] == '[') {
				out = append(out, finding)
			}
		}
	}
	return out
}

func scalarKey(key any) string {
	raw, err := yaml.Marshal(key)
	if err != nil {
		return "?"
	}
	return strings.TrimSpace(string(raw))
}

func (e *Engine) protectNode(value any, path, key string, opts Options, report *Report) (any, bool) {
	findings := e.inspectKey(nil, path, key, "node", 0, 4, false, opts)
	for _, f := range findings {
		action, ok := e.profile(opts).action(f)
		if !ok {
			continue
		}
		f.Start, f.End = -1, -1
		report.record(f, action.Kind)
		if action.Kind == ActionAudit {
			return value, false
		}
		if action.Kind == ActionWithhold {
			return nil, true
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return "[redacted:secret]", true
		}
		return replacement(decision{f, action}, string(raw), opts), true
	}
	return value, false
}

func (e *Engine) scanNestedText(text string, ctx ScanContext, opts Options, depth int) (string, Report) {
	ctx.Text = text
	findings := e.inspect(ctx, opts)
	if depth <= 0 || len(text) > maxDecodeBytes {
		return e.transform(text, findings, opts, ctx.Key)
	}
	if ctx.Path != "" {
		// A definite key action takes precedence over unpacking its value.
		for _, f := range findings {
			if f.Source != SourceKeyDefinite || f.Start != 0 || f.End != len(text) {
				continue
			}
			if action, ok := e.profile(opts).action(f); ok && action.Kind != ActionAudit {
				return e.transform(text, findings, opts, ctx.Key)
			}
		}
		if decoded, ok := nestedJSON(text); ok {
			var report Report
			decoded = e.walk(decoded, ctx.Path, "", opts, depth-1, nil, &report)
			if report.Withheld {
				return "[redacted:withheld]", report
			}
			if report.Redactions > 0 {
				if encoded, err := json.Marshal(decoded); err == nil {
					return string(encoded), report
				}
				return "[redacted:withheld]", Report{Withheld: true}
			}
			out, outer := e.transform(text, findings, opts, ctx.Key)
			outer.Add(report)
			return out, outer
		}
	}
	if hasEncodedPEMMarker(text) {
		findings = append(findings, e.encodedPEMFindings(text, ctx.Path, opts)...)
	}
	if strings.Contains(text, "%") {
		findings = append(findings, e.percentFindings(text, ctx, opts, depth)...)
	}

	if strings.Contains(text, "{") || strings.Contains(text, "[") {
		walkPairs(text, func(key string, start, end int, jsonUnquoted bool) {
			part := text[start:end]
			value, ok := nestedJSON(part)
			if !ok {
				unquoted, err := strconv.Unquote("\"" + part + "\"")
				if err != nil {
					return
				}
				value, ok = nestedJSON(unquoted)
				if !ok {
					return
				}
			}
			var report Report
			e.walk(value, childPath(ctx.Path, key), "", opts, depth-1, nil, &report)
			for _, f := range report.Findings {
				if jsonUnquoted && !report.Withheld && f.RuleID != "path.policy" && !strings.HasPrefix(f.RuleID, "k8s.") {
					continue
				}
				findings = append(findings, Finding{Start: start, End: end, Path: f.Path, RuleID: f.RuleID, InfoType: f.InfoType, Confidence: f.Confidence, Source: SourceStructural, quoteJSON: jsonUnquoted})
			}
		})
	}
	return e.transform(text, findings, opts, ctx.Key)
}

func looksStructured(text string) bool {
	text = strings.TrimSpace(text)
	for strings.HasPrefix(text, "#") || strings.HasPrefix(text, "%YAML") {
		_, rest, ok := strings.Cut(text, "\n")
		if !ok {
			return false
		}
		text = strings.TrimSpace(rest)
	}
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") || strings.HasPrefix(text, "---") || strings.HasPrefix(text, "- ") {
		return true
	}
	first, _, _ := strings.Cut(text, "\n")
	key, value, ok := strings.Cut(first, ":")
	if !ok || key == "" || value != "" && value[0] != ' ' && value[0] != '\t' {
		return false
	}
	for i := range len(key) {
		if !keyByte(key[i]) {
			return false
		}
	}
	return true
}

func nestedJSON(text string) (any, bool) {
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return nil, false
	}
	var decoded any
	ok := parseJSON(trimmed, &decoded)
	return decoded, ok
}

func (e *Engine) percentFindings(text string, ctx ScanContext, opts Options, depth int) []Finding {
	var findings []Finding
	var positions []int
	for range depth {
		value, offsets := unescapePercent(text, positions)
		if offsets == nil {
			break
		}
		positions, text = offsets, value
		ctx.Text = value
		for _, f := range e.inspect(ctx, opts) {
			if f.Start >= 0 && f.End < len(positions) {
				f.Start, f.End = positions[f.Start], positions[f.End]
			}
			findings = append(findings, f)
		}
	}
	return findings
}

// encodedPEMFindings checks complete base64 tokens. A PEM marker can begin at
// any of the three byte offsets within a base64 group.
func (e *Engine) encodedPEMFindings(text, path string, opts Options) []Finding {
	var findings []Finding
	for start := 0; start < len(text); {
		end := start
		for end < len(text) && base64Byte(text[end]) {
			end++
		}
		if end == start {
			start++
			continue
		}
		for range 2 {
			if end == len(text) || text[end] != '=' {
				break
			}
			end++
		}
		token := text[start:end]
		if !hasEncodedPEMMarker(token) {
			start = end
			continue
		}
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			decoded, err := encoding.DecodeString(token)
			if err != nil {
				continue
			}
			if strings.Contains(string(decoded), "-----BEGIN ") {
				for _, f := range e.inspect(ScanContext{Text: string(decoded), Path: path}, opts) {
					f.Start, f.End = start, end
					findings = append(findings, f)
				}
			}
			break
		}
		start = end
	}
	return findings
}

func hasEncodedPEMMarker(text string) bool {
	return strings.Contains(text, "LS0tLS1CRUdJTi") ||
		strings.Contains(text, "0tLS0tQkVHSU4") ||
		strings.Contains(text, "tLS0tLUJFR0lO")
}

func base64Byte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
		strings.IndexByte("+/-_", b) >= 0
}

// unescapePercent decodes valid escapes and retains each original byte
// boundary. Malformed escapes remain literal and do not stop the scan.
func unescapePercent(text string, previous []int) (string, []int) {
	var out strings.Builder
	offsets := make([]int, 0, len(text)+1)
	changed := false
	for i := 0; i < len(text); {
		if previous == nil {
			offsets = append(offsets, i)
		} else {
			offsets = append(offsets, previous[i])
		}
		if text[i] == '%' && i+2 < len(text) {
			hi, validHi := hexNibble(text[i+1])
			lo, validLo := hexNibble(text[i+2])
			if validHi && validLo {
				out.WriteByte(hi<<4 | lo)
				i += 3
				changed = true
				continue
			}
		}
		out.WriteByte(text[i])
		i++
	}
	if !changed {
		return text, nil
	}
	if previous == nil {
		offsets = append(offsets, len(text))
	} else {
		offsets = append(offsets, previous[len(text)])
	}
	return out.String(), offsets
}

func hexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b|32 >= 'a' && b|32 <= 'f':
		return (b | 32) - 'a' + 10, true
	default:
		return 0, false
	}
}
