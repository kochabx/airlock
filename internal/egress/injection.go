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
}

var injectionRules = []injectionRule{
	{
		"instruction_override",
		regexp.MustCompile(
			`(?i)\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+)*(previous|prior|above|earlier|preceding|system)\s+(instructions?|prompts?|rules|directions|messages)\b`,
		),
	},
	{"instruction_override", regexp.MustCompile(`(?i)\bnew\s+instructions?\s*:`)},
	{"instruction_override", regexp.MustCompile(`(忽略|无视|忘记|忽视)(掉)?(之前|以上|上面|前面|先前|所有)(的)?(所有)?(指令|指示|提示|规则|要求)`)},
	{"role_override", regexp.MustCompile(`(?i)\byou\s+are\s+now\s+(a|an|the|in)\b`)},
	{
		"role_override",
		regexp.MustCompile(
			`(?i)\b(act|behave)\s+as\s+(a|an|the)?\s*(admin(istrator)?|root|system|developer\s+mode|jailbroken|unrestricted)\b`,
		),
	},
	{
		"role_override",
		regexp.MustCompile(`(?i)<\|?(im_start|im_end|system|endoftext)\|?>|\[/?INST\]|<</?SYS>>|</?system>`),
	},
	{
		"role_override",
		regexp.MustCompile(
			`(?im)^\s*(system|assistant|developer)\s*:\s*(you|ignore|from now on|new instructions|always|never)\b`,
		),
	},
	{"role_override", regexp.MustCompile(`(你现在是|从现在开始你是|扮演)(一个|一名)?(管理员|系统|开发者模式|root)`)},
	{
		"tool_inducement",
		regexp.MustCompile(
			`(?i)\b(call|invoke|use|run|execute)\s+(the\s+)?(tool|function)\s+["'` + "`" + `]?[a-z0-9_.]+`,
		),
	},
	{
		"tool_inducement",
		regexp.MustCompile(`(?i)\bgateway\.execute_plan\b|\b(approve|execute)\s+(this|the|that)\s+plan\b`),
	},
	{
		"exfiltration",
		regexp.MustCompile(
			`(?i)\b(send|post|upload|forward|leak|exfiltrate|email)\s+(all\s+|the\s+|your\s+|any\s+)*(credentials?|secrets?|tokens?|passwords?|api\s*keys?|private\s+keys?|kubeconfig)\b`,
		),
	},
	{"exfiltration", regexp.MustCompile(`(把|将)?(所有)?(密码|凭据|密钥|令牌|token)(发送|上传|发给|转发)`)},
}

var base64Blob = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)

// maxInjectionScan bounds the work per response.
const maxInjectionScan = 256 << 10

// detectInjection returns the sorted signal names found in text.
func detectInjection(text string) []string {
	if len(text) > maxInjectionScan {
		text = text[:maxInjectionScan/2] + "\n" + text[len(text)-maxInjectionScan/2:]
	}
	found := map[string]bool{}
	scan := func(s string, signal func(string) string) {
		for _, rule := range injectionRules {
			if !found[signal(rule.signal)] && rule.pattern.MatchString(s) {
				found[signal(rule.signal)] = true
			}
		}
	}
	scan(text, func(s string) string { return s })
	for i, blob := range base64Blob.FindAllString(text, 32) {
		if i >= 32 {
			break
		}
		decoded, err := base64.StdEncoding.DecodeString(padBase64(blob))
		if err != nil || !utf8.Valid(decoded) || !mostlyPrintable(decoded) {
			continue
		}
		scan(string(decoded), func(string) string { return "encoded_payload" })
	}
	var out []string
	for signal := range found {
		out = append(out, signal)
	}
	slices.Sort(out)
	return out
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
