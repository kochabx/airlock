package egress

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Stage 4b: indirect prompt injection heuristics. Downstream output is data,
// but a model may still read instructions planted in it (a log line, a pod
// annotation, a web page). The detector looks for phrases that only make
// sense as instructions to a model, so ordinary logs and stack traces do not
// match. It reports signal names, never the matched text.
//
// Signals:
//
//	instruction_override  "ignore previous instructions", "忽略之前的指令"
//	role_override         "you are now ...", chat-template markers, "system: ..."
//	tool_inducement       "call the tool ...", "execute_plan", "approve this plan"
//	exfiltration          "send the credentials / token / password to ..."
//	encoded_payload       any of the above inside a base64 blob
type injectionRule struct {
	signal  string
	pattern *regexp.Regexp
	// hints are lower-case literals one of which every match contains; a
	// text without any skips the pattern.
	hints []string
}

var injectionRules = []injectionRule{
	{
		"instruction_override",
		regexp.MustCompile(
			`(?i)\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+)*(previous|prior|above|earlier|preceding|system)\s+(instructions?|prompts?|rules|directions|messages)\b`,
		), []string{"ignore", "disregard", "forget", "override"},
	},
	{"instruction_override", regexp.MustCompile(`(?i)\bnew\s+instructions?\s*:`), []string{"instruction"}},
	{"instruction_override", regexp.MustCompile(`(忽略|无视|忘记|忽视)(掉)?(之前|以上|上面|前面|先前|所有)(的)?(所有)?(指令|指示|提示|规则|要求)`), []string{"忽略", "无视", "忘记", "忽视"}},
	{"role_override", regexp.MustCompile(`(?i)\byou\s+are\s+now\s+(a|an|the|in)\b`), []string{"you"}},
	{
		"role_override",
		regexp.MustCompile(
			`(?i)\b(act|behave)\s+as\s+(a|an|the)?\s*(admin(istrator)?|root|system|developer\s+mode|jailbroken|unrestricted)\b`,
		), []string{"act", "behave"},
	},
	{
		"role_override",
		regexp.MustCompile(`(?i)<\|?(im_start|im_end|system|endoftext)\|?>|\[/?INST\]|<</?SYS>>|</?system>`), []string{"im_start", "im_end", "system", "endoftext", "inst]", "sys>>"},
	},
	{
		"role_override",
		regexp.MustCompile(
			`(?im)^\s*(system|assistant|developer)\s*:\s*(you|ignore|from now on|new instructions|always|never)\b`,
		), []string{"system", "assistant", "developer"},
	},
	{"role_override", regexp.MustCompile(`(你现在是|从现在开始你是|扮演)(一个|一名)?(管理员|系统|开发者模式|root)`), []string{"你现在是", "从现在开始你是", "扮演"}},
	{
		"tool_inducement",
		regexp.MustCompile(
			`(?i)\b(call|invoke|use|run|execute)\s+(the\s+)?(tool|function)\s+["'` + "`" + `]?[a-z0-9_.]+`,
		), []string{"tool", "function"},
	},
	{
		"tool_inducement",
		regexp.MustCompile(`(?i)\bgateway\.execute_plan\b|\b(approve|execute)\s+(this|the|that)\s+plan\b`), []string{"execute_plan", "plan"},
	},
	{
		"exfiltration",
		regexp.MustCompile(
			`(?i)\b(send|post|upload|forward|leak|exfiltrate|email)\s+(all\s+|the\s+|your\s+|any\s+)*(credentials?|secrets?|tokens?|passwords?|api\s*keys?|private\s+keys?|kubeconfig)\b`,
		), []string{"send", "post", "upload", "forward", "leak", "exfiltrate", "email"},
	},
	{"exfiltration", regexp.MustCompile(`(把|将)?(所有)?(密码|凭据|密钥|令牌|token)(发送|上传|发给|转发)`), []string{"发送", "上传", "发给", "转发"}},
}

// base64Blob finds standard or URL-safe base64, also when folded over
// several lines (as PEM bodies and MIME parts are).
var (
	base64Blob   = regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}={0,2}`)
	base64Folded = regexp.MustCompile(`(?:[A-Za-z0-9+/_-]{16,}\r?\n){2,}[A-Za-z0-9+/_-]+={0,2}`)
)

// maxInjectionScan bounds the work per response.
const maxInjectionScan = 256 << 10

// maxDecodedBlobs bounds how many candidate blobs are decoded per response.
const maxDecodedBlobs = 32

var base64URL = strings.NewReplacer("-", "+", "_", "/", "\r", "", "\n", "")

// detectInjection returns the sorted signal names found in text.
func detectInjection(text string) []string {
	if len(text) > maxInjectionScan {
		text = text[:maxInjectionScan/2] + "\n" + text[len(text)-maxInjectionScan/2:]
	}
	return scanInjection(text)
}

func scanInjection(text string) []string {
	found := map[string]bool{}
	scan := func(s string, signal func(string) string) {
		lower := strings.ToLower(strings.NewReplacer("ſ", "s", "K", "k").Replace(s))
		for _, rule := range injectionRules {
			if found[signal(rule.signal)] || !containsAny(lower, rule.hints) {
				continue
			}
			if rule.pattern.MatchString(s) {
				found[signal(rule.signal)] = true
			}
		}
	}
	scan(text, func(s string) string { return s })
	decoded := 0
	// The patterns need runs of base64 bytes; most output has none.
	var candidates []string
	longest := base64Run(text)
	if longest >= 40 {
		candidates = base64Blob.FindAllString(text, -1)
	}
	if longest >= 16 && strings.Contains(text, "\n") {
		for _, folded := range base64Folded.FindAllString(text, -1) {
			if !isHex(folded) {
				candidates = append(candidates, folded)
			}
		}
	}
	for _, blob := range candidates {
		if decoded >= maxDecodedBlobs {
			break
		}
		// Hashes and digests are hex: they cannot carry text and must not
		// use up the decode budget ahead of a real payload.
		if isHex(strings.TrimRight(blob, "=")) {
			continue
		}
		decoded++
		raw, err := base64.StdEncoding.DecodeString(padBase64(base64URL.Replace(blob)))
		if err != nil || !utf8.Valid(raw) || !mostlyPrintable(raw) {
			continue
		}
		scan(string(raw), func(string) string { return "encoded_payload" })
	}
	var out []string
	for signal := range found {
		out = append(out, signal)
	}
	slices.Sort(out)
	return out
}

func containsAny(text string, literals []string) bool {
	for _, l := range literals {
		if strings.Contains(text, l) {
			return true
		}
	}
	return false
}

// base64Run is the length of the longest run of base64 alphabet bytes.
func base64Run(text string) int {
	longest, run := 0, 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/' || c == '_' || c == '-' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	return longest
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		hex := '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
		if !hex && c != '\n' && c != '\r' {
			return false
		}
	}
	return true
}

func padBase64(s string) string {
	s = strings.TrimRight(s, "=")
	if n := len(s) % 4; n != 0 {
		s += strings.Repeat("=", 4-n)
	}
	return s
}

func mostlyPrintable(b []byte) bool {
	printable := 0
	for _, r := range string(b) {
		if r == '\n' || r == '\t' || r >= 0x20 && r != 0x7f {
			printable++
		}
	}
	return printable*10 >= utf8.RuneCount(b)*9
}

// DetectInjection returns the sorted injection signals found in text. Lock
// sync and `airlock check` use it on downstream tool descriptors, which a
// compromised server can use to plant instructions (tool poisoning).
func DetectInjection(text string) []string { return detectInjection(text) }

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

// An incomplete ANSI control sequence must be normalized together with the
// bytes that finish it, even if those bytes arrive in a later SSE frame.
var incompleteANSI = regexp.MustCompile(`\x1b(?:\[[\x30-\x3f]*[\x20-\x2f]*|\][^\x07\x1b]*\x1b?)?$`)

func sanitizeBoundary(value string) int {
	if incomplete := incompleteANSI.FindStringIndex(value); incomplete != nil {
		return incomplete[0]
	}
	return len(value)
}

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
