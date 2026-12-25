package egress

import (
	"context"
	"errors"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/dataplane/dlp"
	"strings"
)

// Middleware applies egress processing to every result.
func Middleware(egress broker.EgressProcessor) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			// Progress messages are downstream output too: they reach the
			// caller only through the same redaction, and not at all when
			// the processor cannot scrub them.
			if sink := protocol.ProgressSink(ctx); sink != nil {
				scrub, ok := egress.(progressScrubber)
				ctx = protocol.WithProgress(ctx, func(p protocol.Progress) {
					if !ok {
						return // fail closed: unscrubbable progress is dropped
					}
					message, keep := scrub.ScrubProgress(ctx, call, p.Message)
					if !keep {
						return
					}
					p.Message = message
					sink(p)
				})
			}
			result, err := next(ctx, call)
			if err != nil {
				return nil, withToolError(ctx, egress, call, err)
			}
			if result == nil {
				return nil, nil
			}
			return egress.Process(ctx, call, result)
		}
	}
}

// ScrubLine redacts one log line with the default standard profile (no
// pseudonyms, no per-call fields) and strips control characters. It backs
// the stderr capture of local stdio upstreams, which never pass through a
// call's egress obligations.
func (p Processor) ScrubLine(line string) string {
	s := &scrubber{engine: p.engine(), ctx: context.Background(), observe: p.Observe}
	return strings.Join(strings.Fields(sanitize(s.document(sanitize(line)))), " ")
}

// withToolError shows a downstream tool's error text to the caller, so an
// agent can fix its call, after the same redaction as progress messages. Text
// that cannot be scrubbed or looks like instructions to the model is dropped
// and the generic message stays.
func withToolError(ctx context.Context, egress broker.EgressProcessor, call *broker.Call, err error) error {
	rejection, ok := errors.AsType[*broker.Rejection](err)
	if !ok || rejection.Detail == "" {
		return err
	}
	shown := *rejection
	shown.Detail = ""
	scrub, ok := egress.(progressScrubber)
	if !ok {
		return &shown
	}
	detail, ok := scrub.ScrubProgress(ctx, call, rejection.Detail)
	if !ok || detail == "" {
		return &shown
	}
	shown.Message += ": " + detail
	return &shown
}

var _ protocol.ContentScrubber = Processor{}

const streamOverlap = 1024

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

func (ts *textScrubber) ScrubValue(value any) (any, int, []string, bool) {
	out, report := ts.scrubber.engine.ScanValue(sanitizeJSONKeys(value), ts.scrubber.opts)
	reporter := *ts.scrubber
	reporter.record(report)
	if report.Withheld {
		return nil, report.Redactions, nil, true
	}
	encoded, err := jsonMarshal(out)
	if err != nil {
		return nil, report.Redactions, nil, true
	}
	signals := detectInjection(encoded)
	return out, report.Redactions, signals, ts.blockInj && len(signals) > 0
}

func (ts *textScrubber) Scrub(text string) protocol.TextScrubResult {
	redacted, report := ts.scrubber.engine.ScanDocument(sanitize(text), ts.scrubber.opts)
	reporter := *ts.scrubber
	reporter.record(report)
	redacted = sanitize(redacted)
	signals := detectInjection(redacted)
	return protocol.TextScrubResult{
		Text:      redacted,
		Redacted:  report.Redactions,
		Injection: signals,
		Blocked:   report.Withheld || ts.blockInj && len(signals) > 0,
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
	stream := s.engine.NewStream(s.opts)
	stream.Normalize = sanitize
	stream.NormalizeBoundary = sanitizeBoundary
	return &streamScrubber{
		scrubber: s,
		stream:   stream,
		blockInj: opts.BlockPromptInjection,
	}, nil
}

type streamScrubber struct {
	scrubber *scrubber
	blockInj bool
	stream   *dlp.Stream
	// injTail keeps a small tail of already-emitted text so injection phrases
	// split across frame boundaries are still caught.
	injTail string
}

func (s *streamScrubber) Write(chunk string) (string, int, []string, bool) {
	return s.emit(s.stream.Write(chunk))
}

func (s *streamScrubber) Flush() (string, int, []string, bool) {
	return s.emit(s.stream.Flush())
}

func (s *streamScrubber) emit(out string, report dlp.Report) (string, int, []string, bool) {
	s.scrubber.record(report)
	if out == "" {
		return "", report.Redactions, nil, report.Withheld
	}
	cleaned := sanitize(out)
	if cleaned != out {
		screened, extra := s.scrubber.engine.ScanDocument(cleaned, s.scrubber.opts)
		s.scrubber.record(extra)
		report.Add(extra)
		cleaned = screened
	}
	signals := detectInjection(s.injTail + cleaned)
	s.injTail = cutRunes(s.injTail+cleaned, streamOverlap, true)
	return cleaned, report.Redactions, signals, report.Withheld || s.blockInj && len(signals) > 0
}
