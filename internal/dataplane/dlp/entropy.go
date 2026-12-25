package dlp

import (
	"math"
	"strings"
	"time"
)

func (e EntropyConfig) high(value string) bool {
	if len(value) < e.MinLength || isBenignValue(value) {
		return false
	}
	var counts [256]int
	hex, base32, alnum, b64 := true, true, true, true
	for i := 0; i < len(value); i++ {
		c := value[i]
		counts[c]++
		l := lowerByte(c)
		letter, digit := l >= 'a' && l <= 'z', c >= '0' && c <= '9'
		hex = hex && (digit || l >= 'a' && l <= 'f')
		base32 = base32 && (letter || c >= '2' && c <= '7')
		alnum = alnum && (letter || digit)
		b64 = b64 && (letter || digit || strings.IndexByte("+/=_-", c) >= 0)
	}
	threshold := 4.6
	switch {
	case hex:
		threshold = e.HexThreshold
	case base32:
		threshold = 3.7
	case alnum:
		threshold = 4.0
	case b64:
		threshold = e.Base64Threshold
	}
	n := float64(len(value))
	if n < 28 {
		threshold = min(threshold, .90*math.Log2(n))
	}
	h := 0.0
	for _, count := range counts {
		if count > 0 {
			p := float64(count) / n
			h -= p * math.Log2(p)
		}
	}
	return h >= threshold && n*h >= e.MinEffectiveBits
}

func isBenignValue(value string) bool {
	if value == "" {
		return true
	}
	for _, pair := range [][2]string{{"${", "}"}, {"{{", "}}"}, {"%", "%"}, {"<", ">"}, {"[redacted:", "]"}} {
		if strings.HasPrefix(value, pair[0]) && strings.HasSuffix(value, pair[1]) {
			return true
		}
	}
	lower := strings.ToLower(value)
	for _, prefix := range []string{"sha256:", "sha512:", "sha1:", "md5:", "blake3:"} {
		if strings.HasPrefix(lower, prefix) && isHex(lower[len(prefix):]) {
			return true
		}
	}
	if len(value) == 36 && value[8] == '-' && value[13] == '-' && value[18] == '-' && value[23] == '-' {
		if isHex(value[:8]) && isHex(value[9:13]) && isHex(value[14:18]) && isHex(value[19:23]) && isHex(value[24:]) {
			return true
		}
	}
	if strings.Contains(value, "://") {
		return true
	}
	if len(value) >= 20 && value[4] == '-' && value[7] == '-' {
		if _, err := time.Parse(time.RFC3339Nano, value); err == nil {
			return true
		}
	}
	if strings.Contains(value, "/") && !strings.ContainsAny(value, "+=") {
		valid := true
		for segment := range strings.SplitSeq(strings.Trim(value, "/"), "/") {
			if segment == "" || len(segment) > 64 || len(segment) >= 16 && !strings.ContainsAny(segment, "-_.") {
				valid = false
				break
			}
			for i := range len(segment) {
				if !keyByte(segment[i]) {
					valid = false
					break
				}
			}
		}
		if valid {
			return true
		}
	}
	for _, sequence := range []string{"0123456789abcdef", "0123456789", "abcdefghijklmnopqrstuvwxyz"} {
		if strings.Contains(sequence+sequence+sequence, lower) {
			return true
		}
	}
	return false
}

func isHex(value string) bool {
	if value == "" {
		return false
	}
	for i := range len(value) {
		c := lowerByte(value[i])
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isPlaceholder(value string) bool {
	if !strings.HasPrefix(value, "[redacted:") || !strings.HasSuffix(value, "]") {
		return false
	}
	return safeID.MatchString(value[len("[redacted:") : len(value)-1])
}
