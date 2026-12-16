package egress

import (
	"context"
	"strings"
	"unicode"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
)

var _ protocol.ContentScrubber = Processor{}

const (
	// streamOverlap holds back a sliding tail window so secrets split across
	// consecutive SSE delta frames are reassembled before DLP runs.
	streamOverlap   = 256
	maxScrubberHold = 64 * streamOverlap
)

func (p Processor) newTextScrubber(ctx context.Context, opts protocol.TextScrubOptions) (*scrubber, error) {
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

// NewTextScrubber creates a reusable text scrubber that resolves session
// pseudonymization state once for an entire request or stream.
func (p Processor) NewTextScrubber(ctx context.Context, opts protocol.TextScrubOptions) (protocol.TextScrubber, error) {
	s, err := p.newTextScrubber(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &textScrubber{
		scrubber: s,
		blockInj: opts.BlockPromptInjection,
	}, nil
}

type textScrubber struct {
	scrubber *scrubber
	blockInj bool
}

func (ts *textScrubber) Scrub(text string) protocol.TextScrubResult {
	before := ts.scrubber.count
	cleaned := sanitize(text)
	redacted := sanitize(ts.scrubber.document(cleaned))
	signals := detectInjection(redacted)
	return protocol.TextScrubResult{
		Text:      redacted,
		Redacted:  ts.scrubber.count - before,
		Injection: signals,
		Blocked:   ts.blockInj && len(signals) > 0,
	}
}

// ScrubText applies DLP redaction, optional session pseudonymization, and
// prompt-injection detection to arbitrary text outside the MCP envelope.
func (p Processor) ScrubText(ctx context.Context, opts protocol.TextScrubOptions, text string) (protocol.TextScrubResult, error) {
	ts, err := p.NewTextScrubber(ctx, opts)
	if err != nil {
		return protocol.TextScrubResult{}, err
	}
	return ts.Scrub(text), nil
}

// NewStreamScrubber creates a bounded sliding-window scrubber for SSE/delta
// streams.
func (p Processor) NewStreamScrubber(ctx context.Context, opts protocol.TextScrubOptions) (protocol.StreamScrubber, error) {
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
	end := safeCut(s.pending, streamOverlap)
	if end == 0 {
		if len(s.pending) < maxScrubberHold {
			return "", 0, nil, false
		}
		// No safe boundary and the hold is full: scrub everything held as
		// one piece rather than split it.
		emit, red, sig, blocked := s.emitSegment(s.pending)
		s.pending = ""
		return emit, red, sig, blocked
	}
	segment := s.pending[:end]
	s.pending = s.pending[end:]
	return s.emitSegment(segment)
}

// safeCut returns how much of pending may be scrubbed now (0 for none): it
// keeps at least overlap bytes back and cuts just after a line break, else
// after whitespace, never inside an open PEM block, so no secret is split
// between segments. A multi-byte whitespace rune (U+3000) is kept whole.
func safeCut(pending string, overlap int) int {
	limit := len(pending) - overlap
	if begin := strings.LastIndex(pending[:limit], "-----BEGIN "); begin >= 0 && pemEnd(pending, begin) > limit {
		limit = begin
	}
	end := strings.LastIndexByte(pending[:limit], '\n') + 1
	if end <= 1 {
		end = 0
		if cut := strings.LastIndexFunc(pending[:limit], unicode.IsSpace); cut > 0 {
			end = afterRune(pending, cut)
		}
	}
	return end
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
	// The kept tail starts on a rune boundary, so a multi-byte character
	// is never split into an invalid sequence that hides a signal.
	if len(out) > streamOverlap {
		s.injTail = cutRunes(out, streamOverlap, true)
	} else {
		s.injTail = cutRunes(s.injTail+out, streamOverlap, true)
	}
	blocked := s.blockInj && len(signals) > 0
	return out, redacted, signals, blocked
}
