package egress

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

const (
	redactedPrefix = "[redacted:"
	redactedSecret = "[redacted:secret]"
	redactedToken  = "[redacted:token]"
	redactedPII    = "[redacted:pii]"
)

func keyPlaceholder(key string) string {
	normalized := normalizeKey(key)
	for _, word := range []string{"token", "cookie", "sessionkey", "authorization"} {
		if strings.Contains(normalized, word) {
			return redactedToken
		}
	}
	return redactedSecret
}

var redactedPlaceholder = regexp.MustCompile(`^\[redacted:[a-z0-9_]+\]$`)

func isRedacted(v any) bool {
	s, ok := v.(string)
	return ok && redactedPlaceholder.MatchString(s)
}

// sensitiveKeys are field-name fragments whose values are always withheld.
var sensitiveKeys = []string{
	"secret",
	"token",
	"password",
	"passwd",
	"authorization",
	"apikey",
	"privatekey",
	"credential",
	"accesskey",
	"sessionkey",
	"cookie",
	"clientkey",
}

func sensitiveKey(key string, fields []string) bool {
	for _, name := range fields {
		if strings.EqualFold(key, name) {
			return true
		}
	}
	normalized := normalizeKey(key)
	for _, word := range sensitiveKeys {
		if strings.Contains(normalized, word) {
			return true
		}
	}
	return false
}

// scrubber applies one call's redaction settings and counts what it removed.
type scrubber struct {
	level      int
	fields     []string
	pseudonyms *pseudonymizer
	count      int
	tuning     *Tuning
}

// Stage 1: structure-aware redaction of decoded JSON/YAML values, including
// Kubernetes manifests.
func (s *scrubber) value(v any) any {
	switch v := v.(type) {
	case map[string]any:
		manifestKind, _ := v["kind"].(string)
		if _, ok := v["apiVersion"]; ok && manifestKind == "Secret" {
			for _, field := range []string{"data", "stringData"} {
				if values, ok := v[field].(map[string]any); ok {
					for key := range values {
						values[key] = redactedSecret
						s.count++
					}
				}
			}
		}
		if annotations, ok := v["annotations"].(map[string]any); ok {
			if _, ok := annotations["kubectl.kubernetes.io/last-applied-configuration"]; ok {
				annotations["kubectl.kubernetes.io/last-applied-configuration"] = redactedSecret
				s.count++
			}
		}
		// Container env entries: {"name": "DB_PASSWORD", "value": "..."}.
		if name, ok := v["name"].(string); ok && sensitiveKey(name, s.fields) {
			if _, ok := v["value"]; ok {
				v["value"] = keyPlaceholder(name)
				s.count++
			}
		}
		for key, item := range v {
			if sensitiveKey(key, s.fields) {
				if isRedacted(item) {
					if str, ok := item.(string); ok {
						v[key] = sanitize(str)
					}
					continue
				}
				v[key] = keyPlaceholder(key)
				s.count++
				continue
			}
			v[key] = s.value(item)
		}
		return v
	case map[any]any:
		// YAML documents with non-string keys decode to map[any]any.
		converted := make(map[string]any, len(v))
		for key, item := range v {
			converted[fmt.Sprint(key)] = item
		}
		return s.value(converted)
	case []any:
		for i, item := range v {
			v[i] = s.value(item)
		}
		return v
	case string:
		return sanitize(s.text(sanitize(v)))
	}
	return v
}

var logfmtPair = regexp.MustCompile(`(^|\s)([A-Za-z_][A-Za-z0-9_.-]*)=("(?:[^"\\]|\\.)*"|[^\s]*)`)

// document redacts a text part. JSON and YAML documents are redacted
// structurally; logfmt lines by key; everything else by content.
func (s *scrubber) document(input string) string {
	trimmed := strings.TrimSpace(input)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var decoded any
		if err := jsonUnmarshal(trimmed, &decoded); err == nil {
			if out, err := jsonMarshal(s.value(decoded)); err == nil {
				return out
			}
		}
	}
	if looksLikeYAML(trimmed) {
		if out, ok := s.yamlStream(input); ok {
			return out
		}
	}
	if !strings.Contains(input, "=") {
		return s.text(input)
	}
	lines := strings.Split(input, "\n")
	for i, line := range lines {
		if !strings.Contains(line, "=") {
			continue
		}
		lines[i] = replaceSubmatches(logfmtPair, line, func(m []string) string {
			if sensitiveKey(m[2], s.fields) {
				s.count++
				return m[1] + m[2] + "=" + keyPlaceholder(m[2])
			}
			return m[0]
		})
	}
	return s.text(strings.Join(lines, "\n"))
}

// yamlStream redacts every document of a multi-document YAML stream (for
// example `kubectl get -o yaml` of several objects separated by ---), so a
// Secret in the third document is redacted like one in the first.
func (s *scrubber) yamlStream(input string) (string, bool) {
	decoder := yaml.NewDecoder(strings.NewReader(input))
	var docs []any
	structured := false
	for {
		var doc any
		err := decoder.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", false
		}
		switch doc.(type) {
		case map[string]any, []any:
			structured = true
		}
		docs = append(docs, doc)
	}
	if !structured {
		return "", false
	}
	var out bytes.Buffer
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(2)
	for _, doc := range docs {
		if err := encoder.Encode(s.value(doc)); err != nil {
			return "", false
		}
	}
	if err := encoder.Close(); err != nil {
		return "", false
	}
	return strings.TrimRight(out.String(), "\n"), true
}

func looksLikeYAML(text string) bool {
	if !strings.Contains(text, ":\n") && !strings.Contains(text, ": ") {
		return false
	}
	first, _, _ := strings.Cut(text, "\n")
	return strings.HasPrefix(first, "apiVersion:") || strings.HasPrefix(first, "---") ||
		(strings.Count(text, "\n") > 0 && strings.HasSuffix(strings.TrimSpace(first), ":"))
}

// text runs stage 2 (content DLP) and stage 3 (pseudonymization).
func (s *scrubber) text(value string) string {
	// The folded copies are computed when a rule first asks for them and
	// again only after a replacement changed value.
	f := newFolds(value)
	apply := func(r *rule) {
		if r.minLevel > s.level || (r.pre != nil && !r.pre(value, f.lower())) {
			return
		}
		replaced := replaceMatches(value, r.findAllFolded(f), r.pattern.NumSubexp(), func(groups []string, loc []int) string {
			match := groups[0]
			if r.validate != nil && !r.validate(match) {
				return match
			}
			if r.entity != "" && s.pseudonyms != nil {
				return s.pseudonyms.replace(r.entity, match)
			}
			s.count++
			if r.replace != "" {
				return string(r.pattern.ExpandString(nil, r.replace, value, loc))
			}
			if r.keep > 0 && len(groups) > r.keep {
				suffix := ""
				if r.name == "dsn_password" {
					suffix = "@"
				}
				return groups[r.keep] + r.placeholder() + suffix
			}
			return r.placeholder()
		})
		if replaced != value {
			value = replaced
			f.reset(value)
		}
	}
	extra := s.tuning.extra()
	for i := range extra {
		apply(&extra[i])
	}
	for i := range rules {
		apply(&rules[i])
	}
	threshold := 4.2
	if s.level >= levelMaximum {
		threshold = 3.5
	}
	return replaceSubmatches(assignment, value, func(groups []string) string {
		if redactedPlaceholder.MatchString(strings.TrimSpace(groups[2])) || entropy(groups[2]) < threshold ||
			s.tuning.allowed(assignmentKey(groups[1])) {
			return groups[0]
		}
		s.count++
		return groups[1] + redactedSecret
	})
}

// replaceSubmatches replaces every match of re in s with replace(groups),
// finding matches and their groups in one pass. Unmatched groups are "".
// It returns s itself when nothing matched.
func replaceSubmatches(re *regexp.Regexp, s string, replace func(groups []string) string) string {
	return replaceMatches(s, re.FindAllStringSubmatchIndex(s, -1), re.NumSubexp(), func(groups []string, _ []int) string {
		return replace(groups)
	})
}

// replaceMatches replaces the given submatch offsets of s.
func replaceMatches(s string, matches [][]int, subexps int, replace func(groups []string, loc []int) string) string {
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	groups := make([]string, subexps+1)
	last := 0
	for _, m := range matches {
		for i := range groups {
			groups[i] = ""
			if m[2*i] >= 0 {
				groups[i] = s[m[2*i]:m[2*i+1]]
			}
		}
		b.WriteString(s[last:m[0]])
		b.WriteString(replace(groups, m))
		last = m[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// assignmentKey extracts the field name from an assignment prefix such as
// ` trace_id="`.
func assignmentKey(prefix string) string {
	key := strings.TrimLeft(prefix, " \t\n,{;")
	if i := strings.IndexAny(key, ":= \t\"'"); i >= 0 {
		key = key[:i]
	}
	return key
}

// MemorySalts is a process-local SaltStore. It holds at most MaxSessions
// salts (evicting the one closest to expiry), sweeps expired salts at most
// once a minute and wipes every salt it drops.
type MemorySalts struct {
	TTL         time.Duration
	MaxSessions int // default 10000
	mu          sync.Mutex
	salts       map[string]memorySalt
	swept       time.Time
}

type memorySalt struct {
	value   []byte
	expires time.Time
}

const saltSweepEvery = time.Minute

func (m *MemorySalts) Salt(_ context.Context, session string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if m.salts == nil {
		m.salts = map[string]memorySalt{}
	}
	ttl := m.TTL
	if ttl <= 0 {
		ttl = time.Hour
	}
	salt, ok := m.salts[session]
	if ok && now.After(salt.expires) {
		m.drop(session)
		ok = false
	}
	if !ok {
		if now.Sub(m.swept) >= saltSweepEvery {
			m.swept = now
			for id, s := range m.salts {
				if now.After(s.expires) {
					m.drop(id)
				}
			}
		}
		if limit := cmp.Or(m.MaxSessions, 10000); len(m.salts) >= limit {
			oldest, at := "", time.Time{}
			for id, s := range m.salts {
				if oldest == "" || s.expires.Before(at) {
					oldest, at = id, s.expires
				}
			}
			m.drop(oldest)
		}
		salt.value = make([]byte, 32)
		if _, err := rand.Read(salt.value); err != nil {
			return nil, err
		}
	}
	salt.expires = now.Add(ttl)
	m.salts[session] = salt
	// A copy: drop zeroes the stored bytes, possibly while a caller is
	// still deriving pseudonyms from what it was handed.
	return bytes.Clone(salt.value), nil
}

// drop forgets a salt and overwrites its bytes.
func (m *MemorySalts) drop(session string) {
	if s, ok := m.salts[session]; ok {
		clear(s.value)
		delete(m.salts, session)
	}
}

func (m *MemorySalts) Forget(_ context.Context, session string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.drop(session)
	return nil
}

// pseudonymizer maps entities to stable placeholders within one session:
// HMAC-SHA256(salt, value), first 6 hex digits.
type pseudonymizer struct {
	salt  []byte
	keys  map[string][]byte
	count *int
}

func (p *pseudonymizer) replace(entity, value string) string {
	// Each entity type gets its own HKDF-derived key, so an IP and a host
	// name with the same text never map to linkable pseudonyms.
	key, ok := p.keys[entity]
	if !ok {
		var err error
		if key, err = hkdf.Key(sha256.New, p.salt, nil, "airlock/pseudonym/"+entity, 32); err != nil {
			key = p.salt
		}
		if p.keys == nil {
			p.keys = map[string][]byte{}
		}
		p.keys[entity] = key
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(strings.ToLower(value)))
	*p.count++
	return "[" + entity + ":" + hex.EncodeToString(mac.Sum(nil))[:6] + "]"
}

// Stage 4: remove characters that hide or restyle text: zero-width and
// bidirectional controls, ANSI escape sequences and other C0 controls.
var (
	ansi = regexp.MustCompile(
		`\x1b(?:\[[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[\x40-\x5a\x5c-\x5f])`,
	)
	invisible = strings.NewReplacer(
		"\u200b",
		"",
		"\u200c",
		"",
		"\u200d",
		"",
		"\u200e",
		"",
		"\u200f",
		"",
		"\u2060",
		"",
		"\u2061",
		"",
		"\u2062",
		"",
		"\u2063",
		"",
		"\u2064",
		"",
		"\ufeff",
		"",
		"\u202a",
		"",
		"\u202b",
		"",
		"\u202c",
		"",
		"\u202d",
		"",
		"\u202e",
		"",
		"\u2066",
		"",
		"\u2067",
		"",
		"\u2068",
		"",
		"\u2069",
		"",
	)
)

func sanitize(value string) string {
	if printableASCII(value) {
		// Nothing to strip: no escape sequence, control or invisible
		// character can hide in printable ASCII.
		return value
	}
	value = ansi.ReplaceAllString(value, "")
	value = invisible.Replace(value)
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, value)
}

// printableASCII reports whether value holds only printable ASCII, tabs
// and line breaks.
func printableASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if c := value[i]; (c < 0x20 && c != '\n' && c != '\t') || c >= 0x7f {
			return false
		}
	}
	return true
}

// Stage 5: keep the head for context and the tail for the latest errors.
// keyLine marks lines worth keeping from an omitted middle section.
var keyLine = regexp.MustCompile(`(?i)\b(error|fatal|panic|exception|traceback|critical)\b`)

// budget keeps the head for context and the tail for the latest output.
// From the omitted middle it keeps error-looking lines first, so a failure
// buried in a long log still reaches the agent.
func budget(data string, maxBytes, maxLines int) (string, bool) {
	truncated := false
	lines := strings.Split(data, "\n")
	if len(lines) > maxLines {
		head := max(1, maxLines/4)
		tail := max(1, maxLines/2)
		quota := max(0, maxLines-head-tail-1)
		middle := lines[head : len(lines)-tail]
		var kept []string
		for _, line := range middle {
			if len(kept) == quota {
				break
			}
			if keyLine.MatchString(line) {
				kept = append(kept, line)
			}
		}
		marker := "... [" + strconv.Itoa(len(middle)-len(kept)) + " lines omitted"
		if len(kept) > 0 {
			marker += ", " + strconv.Itoa(len(kept)) + " error lines kept"
		}
		out := append(lines[:head:head], marker+"] ...")
		out = append(append(out, kept...), lines[len(lines)-tail:]...)
		data = strings.Join(out, "\n")
		truncated = true
	}
	if len(data) > maxBytes {
		marker := "\n... [truncated] ...\n"
		keep := max(0, maxBytes-len(marker))
		head := cutRunes(data, keep/3, false)
		tail := cutRunes(data, keep-len(head), true)
		data = head + marker + tail
		truncated = true
	}
	return data, truncated
}

// cutRunes returns at most n bytes from the start (or end) on a rune boundary.
func cutRunes(s string, n int, fromEnd bool) string {
	if n >= len(s) {
		return s
	}
	if !fromEnd {
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		return s[:n]
	}
	start := len(s) - n
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}
