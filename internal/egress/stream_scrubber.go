package egress

import (
	"context"
	"strings"
	"unicode"

	"airlock/internal/broker"
)

var _ broker.ContentScrubber = Processor{}

const (
	// streamOverlap holds back a sliding tail window so secrets split across
	// consecutive SSE delta frames are reassembled before DLP runs.
	streamOverlap   = 256
	maxScrubberHold = 64 * streamOverlap
)

func (p Processor) newTextScrubber(ctx context.Context, opts broker.TextScrubOptions) (*scrubber, error) {
	call := &broker.Call{
		Principal: broker.Principal{SessionID: opts.SessionID},
		Decision: broker.Decision{
			Obligations: broker.Obligations{
				RedactProfile:        opts.RedactProfile,
				Pseudonymize:         opts.Pseudonymize,
				BlockPromptInjection: opts.BlockPromptInjection,
			},
		},
	}
	return p.scrubber(ctx, call, Limits{})
}

// ScrubText applies DLP redaction, optional session pseudonymization, and
// prompt-injection detection to arbitrary text outside the MCP envelope.
func (p Processor) ScrubText(ctx context.Context, opts broker.TextScrubOptions, text string) (broker.TextScrubResult, error) {
	s, err := p.newTextScrubber(ctx, opts)
	if err != nil {
		return broker.TextScrubResult{}, err
	}
	cleaned := sanitize(text)
	redacted := sanitize(s.document(cleaned))
	signals := detectInjection(redacted)
	return broker.TextScrubResult{
		Text:      redacted,
		Redacted:  s.count,
		Injection: signals,
		Blocked:   opts.BlockPromptInjection && len(signals) > 0,
	}, nil
}

// NewStreamScrubber creates a bounded sliding-window scrubber for SSE/delta
// streams.
func (p Processor) NewStreamScrubber(ctx context.Context, opts broker.TextScrubOptions) (broker.StreamScrubber, error) {
	s, err := p.newTextScrubber(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &streamScrubber{
		scrubber: s,
		blockInj: opts.BlockPromptInjection,
	}, nil
}

type streamScrubber struct {
	scrubber *scrubber
	blockInj bool
	pending  string
	// injTail keeps a small tail of already-emitted text so injection phrases
	// split across frame boundaries are still caught.
	injTail string
}

func (s *streamScrubber) Write(chunk string) (string, int, []string, bool) {
	if chunk == "" {
		return "", 0, nil, false
	}
	s.pending += sanitize(chunk)
	if len(s.pending) <= streamOverlap {
		return "", 0, nil, false
	}
	limit := len(s.pending) - streamOverlap
	if begin := strings.LastIndex(s.pending[:limit], "-----BEGIN "); begin >= 0 && pemEnd(s.pending, begin) > limit {
		limit = begin
	}
	cut := strings.LastIndexByte(s.pending[:limit], '\n')
	if cut <= 0 {
		cut = strings.LastIndexFunc(s.pending[:limit], unicode.IsSpace)
	}
	if cut <= 0 {
		if len(s.pending) < maxScrubberHold {
			return "", 0, nil, false
		}
		emit, red, sig, blocked := s.emitSegment(s.pending)
		s.pending = ""
		return emit, red, sig, blocked
	}
	segment := s.pending[:cut+1]
	s.pending = s.pending[cut+1:]
	return s.emitSegment(segment)
}

func (s *streamScrubber) Flush() (string, int, []string, bool) {
	if s.pending == "" {
		return "", 0, nil, false
	}
	segment := s.pending
	s.pending = ""
	return s.emitSegment(segment)
}

func (s *streamScrubber) emitSegment(segment string) (string, int, []string, bool) {
	before := s.scrubber.count
	out := sanitize(s.scrubber.document(segment))
	redacted := s.scrubber.count - before
	signals := detectInjection(s.injTail + out)
	if len(out) > streamOverlap {
		s.injTail = out[len(out)-streamOverlap:]
	} else {
		combined := s.injTail + out
		if len(combined) > streamOverlap {
			combined = combined[len(combined)-streamOverlap:]
		}
		s.injTail = combined
	}
	blocked := s.blockInj && len(signals) > 0
	return out, redacted, signals, blocked
}
