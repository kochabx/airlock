package dlp

import (
	"cmp"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"sync"
)

type decision struct {
	Finding
	Action
}

func priority(f Finding) int {
	switch f.Source {
	case SourceStructural:
		return 5
	case SourceKnownFormat:
		return 4
	case SourceCustomRule:
		return 3
	case SourceKeyDefinite:
		return 2
	default:
		return 1
	}
}

func resolveOverlaps(spans []decision) []decision {
	slices.SortStableFunc(spans, func(a, b decision) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(priority(b.Finding), priority(a.Finding)),
			cmp.Compare(b.Confidence, a.Confidence), cmp.Compare(b.End, a.End))
	})
	out := spans[:0]
	for _, span := range spans {
		if len(out) == 0 || span.Start >= out[len(out)-1].End {
			out = append(out, span)
			continue
		}
		previous := &out[len(out)-1]
		// Cover the entire union, even when a lower-priority finding extends it.
		end := max(previous.End, span.End)
		if previous.Kind == ActionMask && span.Kind != ActionMask {
			previous.Action = Action{Kind: ActionRedact, Tag: "secret"}
		}
		if end != previous.End || span.Start == previous.Start && priority(span.Finding) > priority(previous.Finding) {
			start := previous.Start
			quoteJSON := previous.quoteJSON || (span.Start == previous.Start && span.quoteJSON)
			if priority(span.Finding) > priority(previous.Finding) {
				*previous = span
			}
			previous.Start, previous.End = start, end
			previous.quoteJSON = quoteJSON
			if previous.Kind == ActionMask && (span.Kind != ActionMask || start != span.Start || end != span.End) {
				previous.Action = Action{Kind: ActionRedact, Tag: "secret"}
			}
		}
	}
	return out
}

func (e *Engine) transform(text string, findings []Finding, opts Options, key string) (string, Report) {
	p := e.profile(opts)
	var report Report
	var spans []decision
	for _, f := range findings {
		if e.allow.allows(f.Path, key, text[f.Start:f.End]) {
			continue
		}
		a, ok := p.action(f)
		if !ok {
			continue
		}
		if a.Kind == ActionAudit || a.Kind == ActionWithhold {
			report.record(f, a.Kind)
			continue
		}
		spans = append(spans, decision{f, a})
	}
	if report.Withheld {
		return "[redacted:withheld]", report
	}
	if len(spans) == 0 {
		return text, report
	}
	var out strings.Builder
	out.Grow(len(text))
	offset := 0
	for _, d := range resolveOverlaps(spans) {
		out.WriteString(text[offset:d.Start])
		rep := replacement(d, text[d.Start:d.End], opts)
		if d.quoteJSON {
			rep = strconv.Quote(rep)
		}
		out.WriteString(rep)
		report.record(d.Finding, d.Kind)
		offset = d.End
	}
	out.WriteString(text[offset:])
	return out.String(), report
}

func (r *Report) record(f Finding, action ActionKind) {
	if r.RuleCounts == nil {
		r.RuleCounts = make(map[string]int)
	}
	r.RuleCounts[f.RuleID]++
	// Paths can contain arbitrary object keys. Only emit simple identifier paths.
	path := f.Path
	if !reportablePath(path) {
		path = ""
	}
	r.Findings = append(r.Findings, SafeFinding{f.Start, f.End, path, f.RuleID, f.InfoType, f.Confidence, action})
	switch action {
	case ActionAudit:
		r.Audited++
	case ActionWithhold:
		r.Withheld = true
	default:
		r.Redactions++
	}
}

func replacement(d decision, value string, opts Options) string {
	switch d.Kind {
	case ActionMask:
		runes := []rune(value)
		if d.KeepHead < len(runes) && d.KeepTail < len(runes)-d.KeepHead {
			c := d.MaskChar
			if c == 0 {
				c = '*'
			}
			return string(runes[:d.KeepHead]) + strings.Repeat(string(c),
				len(runes)-d.KeepHead-d.KeepTail) + string(runes[len(runes)-d.KeepTail:])
		}
	case ActionPseudonymize:
		if opts.Pseudonymize != nil {
			entity := d.Entity
			if entity == "" {
				entity = d.InfoType
			}
			return opts.Pseudonymize(entity, value)
		}
	case ActionHash:
		sum := sha256.Sum256([]byte(value))
		return "[hash:" + hex.EncodeToString(sum[:8]) + "]"
	case ActionRedact, ActionWithhold, ActionAudit: // Use the generic placeholder.
	}
	tag := d.Tag
	if tag == "" {
		tag = "secret"
	}
	return "[redacted:" + tag + "]"
}

func reportablePath(path string) bool {
	if len(path) > 256 || strings.ContainsAny(path, "\"'@:/=\\") {
		return false
	}
	for part := range strings.FieldsFuncSeq(path, func(r rune) bool { return r == '.' || r == '[' || r == ']' }) {
		if len(part) > 24 {
			return false
		}
	}
	return true
}

// NewPseudonymizer maps entities to stable placeholders within one session.
// The returned function is safe for concurrent use.
func NewPseudonymizer(salt []byte) func(string, string) string {
	return (&pseudonymizer{salt: slices.Clone(salt)}).replace
}

type pseudonymizer struct {
	mu   sync.Mutex
	salt []byte
	keys map[string][]byte
}

func (p *pseudonymizer) replace(entity, value string) string {
	// Each entity type gets its own HKDF-derived key, so an IP and a host
	// name with the same text never map to linkable pseudonyms.
	p.mu.Lock()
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
	p.mu.Unlock()
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(strings.ToLower(value)))
	return "[" + entity + ":" + hex.EncodeToString(mac.Sum(nil))[:6] + "]"
}
