package dlp

import "strings"

func enhance(ctx ScanContext, start, end int, base float64, hot, cold []string) float64 {
	if len(hot)+len(cold) == 0 {
		return base
	}
	text := ctx.Text
	left, right := text[max(0, start-48):start], text[end:min(len(text), end+48)]
	if len(left) < 48 {
		left = ctx.Before[max(0, len(ctx.Before)-(48-len(left))):] + left
	}
	if len(right) < 48 {
		right += ctx.After[:min(len(ctx.After), 48-len(right))]
	}
	window := left + " " + right
	words := splitIdentifier(window)
	for _, word := range cold {
		for _, candidate := range words {
			if candidate == word {
				return max(0, base-.35)
			}
		}
	}
	for _, word := range hot {
		for _, candidate := range words {
			if candidate == word || !isASCII(word) && strings.Contains(candidate, word) {
				return min(1, base+.30)
			}
		}
	}
	return base
}
