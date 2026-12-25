package dlp

import (
	"encoding/base64"
	"encoding/json"
	"hash/crc32"
	"net/netip"
	"strings"
	"time"
)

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
	const regionCodes = " 11 12 13 14 15 21 22 23 31 32 33 34 35 36 37 41 42 43 44 45 46 50 51 52 53 54 61 62 63 64 65 71 81 82 "
	if len(id) != 18 || !strings.Contains(regionCodes, " "+id[:2]+" ") {
		return false
	}
	birth, err := time.Parse("20060102", id[6:14])
	if err != nil || birth.Year() < 1800 || birth.After(time.Now()) {
		return false
	}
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

func githubCRC(value string) bool {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	if len(value) != 40 {
		return false
	}
	var checksum uint64
	for _, r := range value[34:] {
		digit := strings.IndexRune(alphabet, r)
		if digit < 0 {
			return false
		}
		checksum = checksum*62 + uint64(digit)
	}
	return checksum == uint64(crc32.ChecksumIEEE([]byte(value[4:34])))
}

func jwtHeader(value string) bool {
	header, _, _ := strings.Cut(value, ".")
	decoded, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return false
	}
	trimmed := strings.TrimSpace(string(decoded))
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return false
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	return json.Unmarshal([]byte(trimmed), &hdr) == nil && hdr.Alg != ""
}

func basicCredentials(value string) bool {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(value)
	}
	if err != nil {
		return false
	}
	_, _, ok := strings.Cut(string(decoded), ":")
	return ok
}

var validators = map[string]func(string) bool{
	"basic_credentials": basicCredentials, "github_crc32": githubCRC, "jwt_header_json": jwtHeader,
	"gb11643_strict": validGB11643, "luhn_iin": validCard, "ipv6": validIPv6,
}
