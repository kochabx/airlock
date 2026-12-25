package egress

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Stage 5: keep the head for context and the tail for the latest errors.
// keyLine marks lines worth keeping from an omitted middle section.
var keyLine = regexp.MustCompile(`(?i)\b(error|fatal|panic|exception|traceback|critical)\b`)

// budget keeps the head for context and the tail for the latest output.
// From the omitted middle it keeps error-looking lines first, so a failure
// buried in a long log still reaches the agent.
func budget(data string, maxBytes, maxLines int) (string, bool) {
	truncated := false
	lines := strings.Split(data, "\n")
	if maxLines <= 0 {
		return "", data != ""
	}
	if len(lines) > maxLines {
		head := maxLines / 4
		tail := min(maxLines-head-1, max(1, maxLines/2))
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
		marker := "... [truncated] ..."
		if maxLines >= 3 {
			marker = "\n" + marker + "\n"
		}
		if maxBytes <= len(marker) {
			return cutRunes(data, max(0, maxBytes), false), true
		}
		keep := max(0, maxBytes-len(marker))
		head := cutRunes(data, keep/3, false)
		tail := cutRunes(data, keep-len(head), true)
		if strings.Count(head, "\n")+strings.Count(tail, "\n")+strings.Count(marker, "\n") >= maxLines {
			return cutRunes(data, maxBytes, false), true
		}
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
