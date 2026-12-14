package egress

import (
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/kochabx/airlock/internal/broker"
)

// rule finds one kind of sensitive value. keep is the capture group to keep
// (a label such as "password="), validate filters false positives.
type rule struct {
	name     string
	pattern  *regexp.Regexp
	keep     int
	replace  string
	validate func(string) bool
	entity   string // non-empty when the value can be pseudonymized instead
	tag      string // category placeholder, defaults to redactedSecret
	minLevel int    // lowest profile level that applies the rule
	// pre is a cheap necessary condition: when it is false the pattern
	// cannot match, so the regular expression is skipped. lower is the
	// text in lower case, computed once per scan.
	pre func(text, lower string) bool
	// starts, when set, are lower-case literals every match begins with
	// (ignoring case); anchored is pattern anchored at the start. Matches
	// are then searched only where a start occurs.
	starts   []string
	anchored *regexp.Regexp
}

func (r *rule) placeholder() string {
	if r.tag != "" {
		return r.tag
	}
	return redactedSecret
}

// folds caches the lower-cased views of one text that the rules share: the
// Unicode fold the prefilters read and the ASCII fold anchored rules scan.
// Each is computed on first use; reset after the text changes.
type folds struct {
	text                    string
	unicode, ascii          string
	hasUnicode, hasASCII    bool
	toASCII, hasToASCIIFlag bool
}

func newFolds(text string) *folds { return &folds{text: text} }

func (f *folds) reset(text string) { *f = folds{text: text} }

func (f *folds) lower() string {
	if !f.hasUnicode {
		f.unicode, f.hasUnicode = foldLower(f.text), true
	}
	return f.unicode
}

func (f *folds) asciiLower() string {
	if !f.hasASCII {
		f.ascii, f.hasASCII = asciiLower(f.text), true
	}
	return f.ascii
}

func (f *folds) foldsToASCII() bool {
	if !f.hasToASCIIFlag {
		f.toASCII, f.hasToASCIIFlag = foldsToASCII(f.text), true
	}
	return f.toASCII
}

// findAll returns the match and group offsets of r in text, like
// FindAllStringSubmatchIndex.
func (r *rule) findAll(text string) [][]int { return r.findAllFolded(newFolds(text)) }

func (r *rule) findAllFolded(f *folds) [][]int {
	text := f.text
	if r.anchored == nil || f.foldsToASCII() {
		return r.pattern.FindAllStringSubmatchIndex(text, -1)
	}
	lower := f.asciiLower()
	var candidates []int
	for _, start := range r.starts {
		for off := 0; ; {
			i := strings.Index(lower[off:], start)
			if i < 0 {
				break
			}
			candidates = append(candidates, off+i)
			off += i + 1
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	slices.Sort(candidates)
	var out [][]int
	next := 0 // matches do not overlap
	for _, at := range slices.Compact(candidates) {
		if at < next {
			continue
		}
		m := r.anchored.FindStringSubmatchIndex(text[at:])
		if m == nil {
			continue
		}
		for i := range m {
			if m[i] >= 0 {
				m[i] += at
			}
		}
		out = append(out, m)
		next = max(m[1], at+1)
	}
	return out
}

// foldsToASCII reports whether text holds a rune that (?i) matching folds
// to an ASCII letter: the long s (U+017F) or the Kelvin sign (U+212A).
func foldsToASCII(text string) bool {
	return strings.Contains(text, "\u017f") || strings.Contains(text, "\u212a")
}

// asciiLower lower-cases ASCII letters only, so offsets match text.
func asciiLower(text string) string {
	for i := 0; i < len(text); i++ {
		if c := text[i]; 'A' <= c && c <= 'Z' {
			b := []byte(text)
			for j := i; j < len(b); j++ {
				if 'A' <= b[j] && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return text
}

// anyOf reports whether text contains one of the literals.
func anyOf(literals ...string) func(text, lower string) bool {
	return func(text, _ string) bool {
		for _, l := range literals {
			if strings.Contains(text, l) {
				return true
			}
		}
		return false
	}
}

// anyFold is anyOf ignoring case; literals must be lower case.
func anyFold(literals ...string) func(text, lower string) bool {
	return func(_, lower string) bool {
		for _, l := range literals {
			if strings.Contains(lower, l) {
				return true
			}
		}
		return false
	}
}

// colons reports whether text has at least n colons.
func colons(n int) func(text, lower string) bool {
	return func(text, _ string) bool { return strings.Count(text, ":") >= n }
}

// foldLower lower-cases text the way (?i) matching folds it to ASCII: the
// long s (U+017F) and the Kelvin sign (U+212A) fold to "s" and "k".
func foldLower(text string) string {
	if isASCII(text) {
		// ASCII folds like strings.ToLower, which returns text itself when
		// there is nothing to lower.
		return strings.ToLower(text)
	}
	return strings.Map(func(r rune) rune {
		switch r {
		case '\u017f':
			return 's'
		case '\u212a':
			return 'k'
		}
		return unicode.ToLower(r)
	}, text)
}

func isASCII(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// digitRun reports whether text has at least n consecutive ASCII digits.
func digitRun(n int) func(text, lower string) bool {
	return func(text, _ string) bool {
		run := 0
		for i := 0; i < len(text); i++ {
			if c := text[i]; c >= '0' && c <= '9' {
				if run++; run >= n {
					return true
				}
			} else {
				run = 0
			}
		}
		return false
	}
}

const (
	levelStandard = 1
	levelStrict   = 2
	levelMaximum  = 3
)

var profileLevels = map[string]int{
	"":                    levelStandard,
	broker.RedactStandard: levelStandard,
	broker.RedactStrict:   levelStrict,
	broker.RedactMaximum:  levelMaximum,
}

var rules = []rule{
	{
		name:     "pem_private_key",
		pattern:  regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`),
		minLevel: levelStandard, pre: anyOf("-----BEGIN "),
	},
	{
		name:     "aws_access_key",
		pattern:  regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b`),
		minLevel: levelStandard, pre: anyOf("AKIA", "ASIA", "AGPA", "AIDA", "AROA"),
	},
	{name: "aliyun_access_key", pattern: regexp.MustCompile(`\bLTAI[0-9A-Za-z]{12,20}\b`), minLevel: levelStandard, pre: anyOf("LTAI")},
	{name: "tencent_secret_id", pattern: regexp.MustCompile(`\bAKID[0-9A-Za-z]{32}\b`), minLevel: levelStandard, pre: anyOf("AKID")},
	{name: "gcp_api_key", pattern: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), minLevel: levelStandard, pre: anyOf("AIza")},
	{name: "github_token", pattern: regexp.MustCompile(`\bgh[pousr]_[0-9A-Za-z]{36,}\b`), tag: redactedToken, minLevel: levelStandard, pre: anyOf("ghp_", "gho_", "ghu_", "ghs_", "ghr_")},
	{name: "slack_token", pattern: regexp.MustCompile(`\bxox[abprs]-[0-9A-Za-z-]{10,}\b`), tag: redactedToken, minLevel: levelStandard, pre: anyOf("xox")},
	{
		name:     "gitlab_token",
		pattern:  regexp.MustCompile(`\bgl(?:pat|rt|dt|ft|ptt|cbt|imt|soat)-[0-9A-Za-z_-]{20,}\b`),
		tag:      redactedToken,
		minLevel: levelStandard, pre: anyOf("glpat-", "glrt-", "gldt-", "glft-", "glptt-", "glcbt-", "glimt-", "glsoat-"),
	},
	{name: "vault_token", pattern: regexp.MustCompile(`\bhv[sbr]\.[0-9A-Za-z_-]{24,}\b`), tag: redactedToken, minLevel: levelStandard, pre: anyOf("hvs.", "hvb.", "hvr.")},
	{
		name:     "grafana_token",
		pattern:  regexp.MustCompile(`\b(?:glsa_[0-9A-Za-z]{32}_[0-9a-fA-F]{8}|glc_[0-9A-Za-z+/=_-]{32,})\b`),
		tag:      redactedToken,
		minLevel: levelStandard, pre: anyOf("glsa_", "glc_"),
	},
	{
		name:     "llm_api_key",
		pattern:  regexp.MustCompile(`\bsk-(?:proj|ant|svcacct|admin)-[0-9A-Za-z_-]{20,}\b`),
		minLevel: levelStandard, pre: anyOf("sk-"),
	},
	{
		name:     "cookie_header",
		pattern:  regexp.MustCompile(`(?im)^(\s*(?:set-)?cookie\s*:\s*)\S.*$`),
		keep:     1,
		tag:      redactedToken,
		minLevel: levelStandard, pre: anyFold("cookie"),
	},
	{
		name:     "jwt",
		pattern:  regexp.MustCompile(`\beyJ[0-9A-Za-z_-]{8,}\.eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\b`),
		tag:      redactedToken,
		minLevel: levelStandard, pre: anyOf("eyJ"),
	},
	{name: "bearer", pattern: regexp.MustCompile(`(?i)(bearer\s+)[a-z0-9._~+/=-]+`), keep: 1, tag: redactedToken, minLevel: levelStandard, pre: anyFold("bearer")},
	{
		name:     "basic_auth",
		pattern:  regexp.MustCompile(`(?i)(basic\s+)[a-z0-9+/=]{8,}`),
		keep:     1,
		minLevel: levelStandard, pre: anyFold("basic"),
	},
	{
		name:     "dsn_password",
		pattern:  regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s@/]+(@)`),
		keep:     1,
		minLevel: levelStandard, pre: anyOf("://"),
	},
	credentialAssignment,
	{name: "cn_mobile", pattern: regexp.MustCompile(`\b(?:\+?86[- ]?)?1[3-9][0-9]{9}\b`), tag: redactedPII, minLevel: levelStandard, pre: digitRun(11)},
	{
		name:     "cn_id_card",
		pattern:  regexp.MustCompile(`\b[1-9][0-9]{16}[0-9Xx]\b`),
		validate: validGB11643,
		tag:      redactedPII,
		minLevel: levelStandard, pre: digitRun(17),
	},
	{name: "bank_card", pattern: regexp.MustCompile(`\b[0-9]{13,19}\b`), validate: validCard, tag: redactedPII, minLevel: levelStandard, pre: digitRun(13)},
	// Hosts and addresses help troubleshooting; only stricter profiles hide them.
	{
		name:     "internal_host",
		pattern:  regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+(?:internal|local|svc|corp|lan)(?:\.cluster\.local)?\b`),
		entity:   "HOST",
		minLevel: levelStrict, pre: anyFold(".internal", ".local", ".svc", ".corp", ".lan"),
	},
	{
		name:     "email",
		pattern:  regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`),
		entity:   "EMAIL",
		minLevel: levelStrict, pre: anyOf("@"),
	},
	{
		name: "ipv4",
		pattern: regexp.MustCompile(
			`\b(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}\b`,
		),
		entity:   "IP",
		minLevel: levelStrict, pre: anyOf("."),
	},
	{
		name:     "ipv6",
		pattern:  regexp.MustCompile(`(?i)(?:\b[0-9a-f]{1,4}|)(?::[0-9a-f]{0,4}){2,7}`),
		validate: validIPv6,
		entity:   "IP",
		minLevel: levelStrict, pre: colons(2),
	},
}

// credentialKeys are the field names credential_assignment redacts.
const credentialKeys = `token|password|passwd|pwd|secret|api[_-]?key|access[_-]?key|secret[_-]?key|authorization|credential|` +
	`client[_-]?key[_-]?data|(?:set-)?cookie`

//nolint:gosec // G101: DLP regex pattern, not a credential
const credentialValue = `s?\s*["']?\s*[:=]\s*)(?:"(?:[^"\\\n]|\\.)*"|'[^'\n]*'|[^\s,"'}]+)`

var credentialAssignment = rule{
	name:     "credential_assignment",
	pattern:  regexp.MustCompile(`(?i)((?:` + credentialKeys + `)` + credentialValue),
	anchored: regexp.MustCompile(`(?i)^((?:` + credentialKeys + `)` + credentialValue),
	starts:   []string{"token", "passw", "pwd", "secret", "api", "access", "authorization", "credential", "client", "cookie", "set-cookie"},
	keep:     1,
	minLevel: levelStandard,
}

// highEntropy finds random-looking values in assignment and header contexts,
// catching secrets of unknown formats.
var assignment = regexp.MustCompile(`(?i)((?:^|[\s,{;])[a-z_][a-z0-9_.-]*\s*[:=]\s*["']?)([A-Za-z0-9+/=_\-.]{20,})`)

// entropy is the Shannon entropy of value in bits per character. ASCII
// input, which assignment matches always are, is counted on the stack.
func entropy(value string) float64 {
	if value == "" {
		return 0
	}
	var ascii [128]int
	var other map[rune]int
	n := 0
	for _, r := range value {
		n++
		if r < 128 {
			ascii[r]++
			continue
		}
		if other == nil {
			other = map[rune]int{}
		}
		other[r]++
	}
	var h float64
	add := func(c int) {
		if c > 0 {
			p := float64(c) / float64(n)
			h -= p * math.Log2(p)
		}
	}
	for _, c := range ascii {
		add(c)
	}
	for _, c := range other {
		add(c)
	}
	return h
}

// defaultAllowKeys are fields whose random-looking values are identifiers
// needed for troubleshooting, not secrets: trace and request IDs, UIDs,
// commits and image digests. Normalized: lower case without _ - and dots.
var defaultAllowKeys = []string{
	"traceid",
	"spanid",
	"parentid",
	"requestid",
	"correlationid",
	"uid",
	"poduid",
	"containerid",
	"commit",
	"commitid",
	"revision",
	"digest",
	"sha",
	"sha1",
	"sha256",
	"imageid",
	"image",
	"checksum",
	"etag",
	"resourceversion",
}

// keySeparators are dropped when field names are compared.
var keySeparators = strings.NewReplacer("_", "", "-", "", ".", "")

func normalizeKey(key string) string {
	return strings.ToLower(keySeparators.Replace(key))
}

// cardRanges are issuer prefixes (IIN/BIN) and lengths of the major card
// networks. A number must fall in one of them and pass the Luhn check, so
// millisecond timestamps (they start with 1), snowflake IDs and order
// numbers are rarely mistaken for cards.
var cardRanges = []struct {
	low, high      int // prefix range, inclusive
	digits         int // prefix length
	minLen, maxLen int
}{
	{4, 4, 1, 13, 19},       // Visa
	{51, 55, 2, 16, 16},     // Mastercard
	{2221, 2720, 4, 16, 16}, // Mastercard 2-series
	{34, 34, 2, 15, 15},     // American Express
	{37, 37, 2, 15, 15},     // American Express
	{62, 62, 2, 16, 19},     // UnionPay
	{3528, 3589, 4, 16, 19}, // JCB
	{6011, 6011, 4, 16, 19}, // Discover
	{644, 649, 3, 16, 19},   // Discover
	{65, 65, 2, 16, 19},     // Discover
	{300, 305, 3, 14, 19},   // Diners Club
	{36, 36, 2, 14, 19},     // Diners Club
	{38, 39, 2, 16, 19},     // Diners Club
}

// validCard accepts numbers with a known issuer prefix and length and a
// valid Luhn checksum.
func validCard(number string) bool {
	for _, r := range cardRanges {
		if len(number) < r.minLen || len(number) > r.maxLen {
			continue
		}
		prefix := 0
		for _, d := range number[:r.digits] {
			prefix = prefix*10 + int(d-'0')
		}
		if prefix >= r.low && prefix <= r.high {
			return validLuhn(number)
		}
	}
	return false
}

// validLuhn checks payment card numbers.
func validLuhn(number string) bool {
	sum, double := 0, false
	for i := len(number) - 1; i >= 0; i-- {
		d := int(number[i] - '0')
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// validGB11643 checks the GB 11643-1999 resident identity number checksum.
func validGB11643(id string) bool {
	weights := []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	checks := "10X98765432"
	sum := 0
	for i, w := range weights {
		sum += int(id[i]-'0') * w
	}
	return strings.EqualFold(string(checks[sum%11]), string(id[17]))
}

// validIPv6 accepts only well-formed IPv6 addresses (including compressed
// "::" forms), so times such as 12:30:45 are never pseudonymized.
func validIPv6(match string) bool {
	if strings.Count(match, ":") < 2 || strings.Trim(match, ":") == "" {
		return false
	}
	addr, err := netip.ParseAddr(match)
	return err == nil && addr.Is6()
}
