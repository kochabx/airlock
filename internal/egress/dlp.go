package egress

import (
	"math"
	"regexp"
	"strings"
)

// rule finds one kind of sensitive value. keep is the capture group to keep
// (a label such as "password="), validate filters false positives.
type rule struct {
	name     string
	pattern  *regexp.Regexp
	keep     int
	validate func(string) bool
	entity   string // non-empty when the value can be pseudonymized instead
	minLevel int    // lowest profile level that applies the rule
}

const (
	levelStandard = 1
	levelStrict   = 2
	levelMaximum  = 3
)

var profileLevels = map[string]int{
	"":                       levelStandard,
	"standard":               levelStandard,
	"strict":                 levelStrict,
	"strict_pii_and_secrets": levelMaximum,
}

var rules = []rule{
	{
		name:     "pem_private_key",
		pattern:  regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`),
		minLevel: levelStandard,
	},
	{
		name:     "aws_access_key",
		pattern:  regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b`),
		minLevel: levelStandard,
	},
	{name: "aliyun_access_key", pattern: regexp.MustCompile(`\bLTAI[0-9A-Za-z]{12,20}\b`), minLevel: levelStandard},
	{name: "tencent_secret_id", pattern: regexp.MustCompile(`\bAKID[0-9A-Za-z]{32}\b`), minLevel: levelStandard},
	{name: "gcp_api_key", pattern: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), minLevel: levelStandard},
	{name: "github_token", pattern: regexp.MustCompile(`\bgh[pousr]_[0-9A-Za-z]{36,}\b`), minLevel: levelStandard},
	{name: "slack_token", pattern: regexp.MustCompile(`\bxox[abprs]-[0-9A-Za-z-]{10,}\b`), minLevel: levelStandard},
	{
		name:     "gitlab_token",
		pattern:  regexp.MustCompile(`\bgl(?:pat|rt|dt|ft|ptt|cbt|imt|soat)-[0-9A-Za-z_-]{20,}\b`),
		minLevel: levelStandard,
	},
	{name: "vault_token", pattern: regexp.MustCompile(`\bhv[sbr]\.[0-9A-Za-z_-]{24,}\b`), minLevel: levelStandard},
	{
		name:     "grafana_token",
		pattern:  regexp.MustCompile(`\b(?:glsa_[0-9A-Za-z]{32}_[0-9a-fA-F]{8}|glc_[0-9A-Za-z+/=_-]{32,})\b`),
		minLevel: levelStandard,
	},
	{
		name:     "llm_api_key",
		pattern:  regexp.MustCompile(`\bsk-(?:proj|ant|svcacct|admin)-[0-9A-Za-z_-]{20,}\b`),
		minLevel: levelStandard,
	},
	{
		name:     "cookie_header",
		pattern:  regexp.MustCompile(`(?im)^(\s*(?:set-)?cookie\s*:\s*)\S.*$`),
		keep:     1,
		minLevel: levelStandard,
	},
	{
		name:     "jwt",
		pattern:  regexp.MustCompile(`\beyJ[0-9A-Za-z_-]{8,}\.eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\b`),
		minLevel: levelStandard,
	},
	{name: "bearer", pattern: regexp.MustCompile(`(?i)(bearer\s+)[a-z0-9._~+/=-]+`), keep: 1, minLevel: levelStandard},
	{
		name:     "basic_auth",
		pattern:  regexp.MustCompile(`(?i)(basic\s+)[a-z0-9+/=]{8,}`),
		keep:     1,
		minLevel: levelStandard,
	},
	{
		name:     "dsn_password",
		pattern:  regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s@/]+(@)`),
		keep:     1,
		minLevel: levelStandard,
	},
	{
		name: "credential_assignment",
		pattern: regexp.MustCompile(
			`(?i)((?:token|password|passwd|pwd|secret|api[_-]?key|access[_-]?key|secret[_-]?key|authorization|credential|client[_-]?key[_-]?data|(?:set-)?cookie)s?\s*["']?\s*[:=]\s*["']?)[^\s,"'}]+`,
		),
		keep:     1,
		minLevel: levelStandard,
	},
	{name: "cn_mobile", pattern: regexp.MustCompile(`\b(?:\+?86[- ]?)?1[3-9][0-9]{9}\b`), minLevel: levelStandard},
	{
		name:     "cn_id_card",
		pattern:  regexp.MustCompile(`\b[1-9][0-9]{16}[0-9Xx]\b`),
		validate: validGB11643,
		minLevel: levelStandard,
	},
	{name: "bank_card", pattern: regexp.MustCompile(`\b[0-9]{13,19}\b`), validate: validCard, minLevel: levelStandard},
	// Hosts and addresses help troubleshooting; only stricter profiles hide them.
	{
		name:     "internal_host",
		pattern:  regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+(?:internal|local|svc|corp|lan)(?:\.cluster\.local)?\b`),
		entity:   "HOST",
		minLevel: levelStrict,
	},
	{
		name:     "email",
		pattern:  regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`),
		entity:   "EMAIL",
		minLevel: levelStrict,
	},
	{
		name: "ipv4",
		pattern: regexp.MustCompile(
			`\b(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}\b`,
		),
		entity:   "IP",
		minLevel: levelStrict,
	},
	{
		name:     "ipv6",
		pattern:  regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b`),
		entity:   "IP",
		minLevel: levelStrict,
	},
}

// highEntropy finds random-looking values in assignment and header contexts,
// catching secrets of unknown formats.
var assignment = regexp.MustCompile(`(?i)((?:^|[\s,{;])[a-z_][a-z0-9_.-]*\s*[:=]\s*["']?)([A-Za-z0-9+/=_\-.]{20,})`)

func entropy(value string) float64 {
	if value == "" {
		return 0
	}
	counts := map[rune]int{}
	for _, r := range value {
		counts[r]++
	}
	var h float64
	n := float64(len([]rune(value)))
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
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

func normalizeKey(key string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "").Replace(key))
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
