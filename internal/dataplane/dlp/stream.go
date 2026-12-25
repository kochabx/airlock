package dlp

import (
	"regexp/syntax"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxStreamHold = 16 << 10

type Stream struct {
	Normalize func(string) string
	// NormalizeBoundary returns a prefix length safe to normalize independently
	// when the current chunk ends inside a control sequence.
	NormalizeBoundary func(string) int
	raw               string
	engine            *Engine
	options           Options
	pending           string
	before            string
	discard           bool
	overlap           int
}

func (e *Engine) NewStream(opts Options) *Stream {
	return &Stream{engine: e, options: opts, overlap: max(1024, e.MaxLookahead())}
}

func (s *Stream) Write(chunk string) (string, Report) {
	if s.discard || chunk == "" {
		return "", Report{}
	}
	var output strings.Builder
	var report Report
	for chunk != "" {
		take := min(len(chunk), MaxStreamHold-len(s.pending)-len(s.raw))
		s.append(chunk[:take])
		chunk = chunk[take:]
		if !s.engine.holdDocument && len(s.pending) > s.overlap {
			limit := len(s.pending) - s.overlap
			for !utf8.RuneStart(s.pending[limit]) {
				limit--
			}
			if cut := streamCut(s.pending, limit); cut > 0 {
				out, r := s.scan(s.pending[:cut], s.pending[cut:])
				output.WriteString(out)
				report.Add(r)
				s.pending = strings.Clone(s.pending[cut:])
				if r.Withheld {
					s.pending = ""
					s.discard = true
					break
				}
			}
		}
		if len(s.pending)+len(s.raw) >= MaxStreamHold {
			out, r := s.withhold("stream.limit")
			output.WriteString(out)
			report.Add(r)
			break
		}
	}
	return output.String(), report
}

func (s *Stream) withhold(rule string) (string, Report) {
	s.pending, s.raw = "", ""
	s.discard = true
	var r Report
	r.record(Finding{Start: -1, End: -1, RuleID: rule, InfoType: "CREDENTIAL_SECRET", Confidence: 1}, ActionWithhold)
	return "[redacted:withheld]", r
}

func (s *Stream) append(chunk string) {
	raw := s.raw + chunk
	end := len(raw)
	for i := end - 1; i >= max(0, end-utf8.UTFMax); i-- {
		if utf8.RuneStart(raw[i]) {
			if !utf8.FullRuneInString(raw[i:]) {
				end = i
			}
			break
		}
	}
	if s.NormalizeBoundary != nil {
		end = s.NormalizeBoundary(raw[:end])
	}
	s.raw = strings.Clone(raw[end:])
	text := raw[:end]
	if s.Normalize != nil {
		text = s.Normalize(text)
	}
	s.pending += strings.ToValidUTF8(text, "�")
}

func (s *Stream) Flush() (string, Report) {
	pending, raw := s.pending, s.raw
	s.pending, s.raw = "", ""
	if s.discard {
		return "", Report{}
	}
	if s.Normalize != nil {
		raw = s.Normalize(raw)
	}
	pending += strings.ToValidUTF8(raw, "�")
	if pending == "" {
		return "", Report{}
	}
	if streamCut(pending+"\n", len(pending)+1) == 0 {
		return s.withhold("stream.boundary")
	}
	return s.scan(pending, "")
}

func (s *Stream) scan(text, after string) (string, Report) {
	if !s.engine.HasProfile(s.options.Profile) {
		return s.withhold("stream.boundary")
	}
	out, r := s.engine.document(text, s.options, s.engine.depth, ScanContext{Before: s.before, After: after[:min(48, len(after))]})
	s.before = strings.Clone(text[max(0, len(text)-48):])
	return out, r
}

// Cut only after a complete line, retaining quoted values and PEM blocks.
func streamCut(text string, limit int) int {
	if limit < len(text) && looksStructured(text) {
		return 0
	}
	var quote byte
	pem, escape := false, false
	last := 0
	for i := 0; i < limit; i++ {
		if quote != 0 {
			if escape {
				escape = false
				continue
			}
			if text[i] == '\\' {
				escape = true
				continue
			}
			if text[i] == quote {
				quote = 0
			}
			continue
		}
		if strings.HasPrefix(text[i:], "-----BEGIN ") {
			pem = true
		}
		if pem && strings.HasPrefix(text[i:], "-----END ") {
			if end := strings.Index(text[i+len("-----END "):], "-----"); end >= 0 {
				end += i + len("-----END -----")
				if end > limit {
					break
				}
				i = end - 1
				pem = false
				continue
			}
		}
		if pem {
			continue
		}
		switch text[i] {
		case '"':
			quote = text[i]
		case '\'':
			if i > 0 && strings.ContainsRune("=: \t", rune(text[i-1])) {
				quote = text[i]
			}
		case '\n':
			last = i + 1
		}
	}
	if last == 0 && !pem && quote == 0 && strings.IndexByte(text, '\n') < 0 {
		// Text made up of non-ASCII words can be emitted at a rune boundary.
		// ASCII lines can contain assignments, URLs and encoded credentials.
		for i, r := range text[:limit] {
			if r < utf8.RuneSelf && !unicode.IsSpace(r) {
				return 0
			}
			if unicode.IsSpace(r) {
				last = i + utf8.RuneLen(r)
			}
		}
	}
	return last
}

func streamPattern(pattern string) (int, bool) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return MaxStreamHold, true
	}
	return patternWidth(re)
}

func patternWidth(re *syntax.Regexp) (int, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		width := 0
		for _, r := range re.Rune {
			width += utf8.RuneLen(r)
		}
		if re.Flags&syntax.FoldCase != 0 {
			width = len(re.Rune) * utf8.UTFMax
		}
		return width, strings.ContainsRune(string(re.Rune), '\n')
	case syntax.OpCharClass:
		for i := 0; i+1 < len(re.Rune); i += 2 {
			if re.Rune[i] <= 10 && re.Rune[i+1] >= 10 {
				return utf8.UTFMax, true
			}
		}
		return utf8.UTFMax, false
	case syntax.OpAnyCharNotNL:
		return utf8.UTFMax, false
	case syntax.OpAnyChar:
		return utf8.UTFMax, true
	default:
		// Composite expressions aggregate their operands below.
	}
	width, crossesLine := 0, false
	for _, child := range re.Sub {
		n, crosses := patternWidth(child)
		crossesLine = crossesLine || crosses
		if re.Op == syntax.OpAlternate {
			width = max(width, n)
		} else {
			width = min(MaxStreamHold, width+n)
		}
	}
	if re.Op == syntax.OpRepeat && re.Max >= 0 {
		return min(MaxStreamHold, width*re.Max), crossesLine
	}
	if crossesLine && width > 0 && (re.Op == syntax.OpStar || re.Op == syntax.OpPlus || re.Op == syntax.OpRepeat) {
		return MaxStreamHold, true
	}
	return width, crossesLine
}
