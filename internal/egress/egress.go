// Package egress governs everything a downstream returns before an agent sees
// it, in five stages: structure-aware redaction, content DLP, session
// pseudonymization, prompt-injection hardening, and budget truncation.
package egress

import (
	"context"
	"encoding/json/v2"
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"airlock/internal/broker"
)

const (
	defaultMaxBytes = 65536
	defaultMaxLines = 200
	// Overlap keeps the end of each streamed chunk until the next one arrives,
	// so a secret split across chunks is still seen whole.
	Overlap = 512
)

func jsonUnmarshal(text string, out *any) error { return json.Unmarshal([]byte(text), out) }

func jsonMarshal(v any) (string, error) {
	raw, err := json.Marshal(v, json.Deterministic(true))
	return string(raw), err
}

// PostCallHook inspects processed output and may withhold it.
type PostCallHook interface {
	PostCall(ctx context.Context, tool string, filtered map[string]any) error
}

// Limits are a binding's configured output controls.
type Limits struct {
	MaxBytes int
	MaxLines int
	// MaxTokens bounds output by an estimated token count (about 4 bytes per token).
	MaxTokens int
	Fields    []string
}

// Processor is the egress enforcement point. It implements EgressProcessor.
var responseBytes, _ = otel.Meter("airlock/egress").Int64Histogram("airlock.egress.response.bytes")

type Processor struct {
	Observe bool
	Limits  func(ctx context.Context, kind, name string) Limits
	Hooks   []PostCallHook
	Salts   broker.SaltStore
	// Tuning adds operator rules and allowKeys (nil: built-ins only).
	Tuning *Tuning
}

var _ broker.EgressProcessor = Processor{}

func tighter(configured, obligation int) int {
	if obligation > 0 && (configured == 0 || obligation < configured) {
		return obligation
	}
	return configured
}

func (p Processor) scrubber(ctx context.Context, call *broker.Call, limits Limits) (*scrubber, error) {
	o := call.Decision.Obligations
	level, ok := profileLevels[o.RedactProfile]
	if !ok {
		return nil, broker.Deny(broker.OutcomeRejected, "redact_profile_unknown", "response withheld by egress policy")
	}
	s := &scrubber{level: level, fields: limits.Fields, tuning: p.Tuning}
	if o.Pseudonymize {
		if p.Salts == nil {
			return nil, broker.Deny(
				broker.OutcomeRejected,
				"pseudonymize_unavailable",
				"response withheld by egress policy",
			)
		}
		session := call.Principal.SessionID
		if session == "" {
			session = call.Principal.Subject + "/" + call.Principal.Agent
		}
		salt, err := p.Salts.Salt(ctx, session)
		if err != nil {
			return nil, broker.Deny(
				broker.OutcomeRejected,
				"pseudonymize_unavailable",
				"response withheld by egress policy",
			)
		}
		s.pseudonyms = &pseudonymizer{salt: salt, count: &s.count}
	}
	return s, nil
}

// progressScrubber is implemented by processors that can sanitize progress
// messages.
type progressScrubber interface {
	ScrubProgress(ctx context.Context, call *broker.Call, message string) (string, bool)
}

// maxProgressMessage bounds one progress message.
const maxProgressMessage = 512

// ScrubProgress applies the call's redaction profile, pseudonyms and
// control-character removal to one progress message. It reports false when
// the message must be dropped.
func (p Processor) ScrubProgress(ctx context.Context, call *broker.Call, message string) (string, bool) {
	if message == "" {
		return "", true
	}
	var limits Limits
	if p.Limits != nil {
		limits = p.Limits(ctx, call.Kind, call.Binding.Name)
	}
	s, err := p.scrubber(ctx, call, limits)
	if err != nil {
		return "", false
	}
	if len(message) > 4*maxProgressMessage {
		// Cut before scrubbing at a word boundary and drop the cut word: a
		// secret split mid-token may no longer match its redaction pattern.
		cut := strings.LastIndexFunc(message[:4*maxProgressMessage], unicode.IsSpace)
		if cut <= 0 {
			return "", false
		}
		message = message[:cut]
	}
	// One line: progress is a status, not a log stream.
	out, _ := budget(strings.Join(strings.Fields(sanitize(s.document(sanitize(message)))), " "), maxProgressMessage, 1)
	if len(detectInjection(out)) > 0 {
		return "", false
	}
	return out, true
}

// mergeSignals returns the sorted union of two signal lists.
func mergeSignals(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}

func (p Processor) Process(ctx context.Context, call *broker.Call, raw *broker.Result) (*broker.Result, error) {
	// Structured data is encoded once, for the size metric and redaction.
	var encoded string
	var encodeErr error
	if raw.Data != nil && (p.Observe || !raw.Trusted) {
		encoded, encodeErr = jsonMarshal(raw.Data)
	}
	if p.Observe {
		bytes := len(encoded)
		for _, part := range raw.Content {
			bytes += len(part)
		}
		responseBytes.Record(ctx, int64(bytes), metric.WithAttributes(attribute.String("phase", "raw")))
	}
	if raw.Trusted {
		return raw, nil
	}
	var limits Limits
	if p.Limits != nil {
		limits = p.Limits(ctx, call.Kind, call.Binding.Name)
	}
	s, err := p.scrubber(ctx, call, limits)
	if err != nil {
		return nil, err
	}
	o := call.Decision.Obligations
	maxBytes := tighter(limits.MaxBytes, o.MaxOutputBytes)
	if maxBytes == 0 {
		maxBytes = defaultMaxBytes
	}
	if limits.MaxTokens > 0 {
		maxBytes = min(maxBytes, limits.MaxTokens*bytesPerToken)
	}
	maxLines := tighter(limits.MaxLines, o.MaxOutputLines)
	if maxLines == 0 {
		maxLines = defaultMaxLines
	}
	// Redaction work is bounded too: only a head and tail window of each
	// part, a few times the output budget, is scanned at all.
	window := max(4*maxBytes, minScanWindow)
	sampled := false
	parts := make([]string, 0, len(raw.Content)+1)
	if raw.Data != nil {
		// Structured data that cannot be encoded is withheld, never passed
		// on unredacted or silently dropped.
		if encodeErr != nil {
			return nil, broker.Reject(broker.OutcomeDownstreamError, "tool response could not be encoded for redaction")
		}
		parts = append(parts, s.document(sanitize(encoded)))
	}
	for _, text := range raw.Content {
		var cut bool
		if text, cut = headTail(text, window); cut {
			sampled = true
		}
		// Control characters go first: an ANSI sequence or zero-width
		// character inside a secret would otherwise split it into pieces
		// no detector matches. Each part is redacted whole, so a PEM block
		// or a multi-line token never straddles a chunk boundary.
		parts = append(parts, s.document(sanitize(text)))
	}
	data := sanitize(strings.Join(parts, "\n"))
	// Scan before the budget cuts anything, so an instruction cannot hide
	// in the part the caller does not see.
	signals := detectInjection(data)
	data, truncated := budget(data, maxBytes, maxLines)
	if truncated {
		// The budget may lift error lines out of a middle section the first
		// scan skipped on very large output; scan what is actually shown.
		signals = mergeSignals(signals, detectInjection(data))
	}
	if len(signals) > 0 {
		call.Injection = signals
		if o.BlockPromptInjection {
			return nil, &broker.Rejection{
				Outcome: broker.OutcomeInjectionWithheld,
				Reason:  "prompt_injection",
				Message: "response withheld: it looks like instructions to the model",
			}
		}
	}
	truncated = truncated || sampled
	// The envelope the model sees stays small: counters and flags appear
	// only when they say something; token estimates and injection signal
	// names go to the audit trail instead.
	call.EstimatedTokens = (len(data) + bytesPerToken - 1) / bytesPerToken
	envelope := map[string]any{
		"kind":    "untrusted_tool_output",
		"tool":    call.Binding.Name,
		"traceId": call.TraceID,
		"data":    data,
	}
	if s.count > 0 {
		envelope["redactionsApplied"] = s.count
	}
	if truncated {
		envelope["truncated"] = true
	}
	if len(signals) > 0 {
		envelope["injectionSuspected"] = true
	}
	for _, hook := range p.Hooks {
		if err := hook.PostCall(ctx, call.Binding.Name, envelope); err != nil {
			return nil, broker.Reject(broker.OutcomeHookRejected, "plugin withheld tool response")
		}
	}
	text, err := jsonMarshal(envelope)
	if err != nil {
		return nil, broker.Reject(broker.OutcomeDownstreamError, "tool response could not be encoded")
	}
	if p.Observe {
		responseBytes.Record(ctx, int64(len(text)), metric.WithAttributes(attribute.String("phase", "returned")))
	}
	return &broker.Result{
		Data:              envelope,
		Text:              text,
		Content:           []string{text},
		Truncated:         truncated,
		RedactionsApplied: s.count,
		Outcome:           raw.Outcome,
		Trusted:           true,
	}, nil
}

const (
	minScanWindow = 256 << 10
	bytesPerToken = 4
)

// headTail keeps the first and last window/2 bytes of text when it is
// larger than window. Cuts fall on line breaks, else on whitespace, else
// the fragment is dropped: half of a token could be half of a secret that
// no longer matches any detector.
func headTail(text string, window int) (string, bool) {
	if len(text) <= window {
		return text, false
	}
	half := window / 2
	head := text[:half]
	switch i, j := strings.LastIndexByte(head, '\n'), strings.LastIndexFunc(head, unicode.IsSpace); {
	case i > 0:
		head = head[:i]
	case j > 0:
		head = head[:j]
	default:
		head = ""
	}
	tail := text[len(text)-half:]
	switch i, j := strings.IndexByte(tail, '\n'), strings.IndexFunc(tail, unicode.IsSpace); {
	case i >= 0:
		tail = tail[i+1:]
	case j >= 0:
		tail = tail[j+1:]
	default:
		tail = ""
	}
	return head + "\n... [" + strconv.Itoa(
		len(text)-len(head)-len(tail),
	) + " bytes omitted before redaction] ...\n" + tail, true
}

// Stream redacts text that arrives in chunks. It holds back at least
// Overlap bytes and cuts only at a line break (else whitespace), never
// inside an open PEM block, so no secret is split between chunks.
type Stream struct {
	redact  func(string) string
	pending string
}

func NewStream(redact func(string) string) *Stream { return &Stream{redact: redact} }

// maxStreamHold bounds how much a Stream holds back looking for a safe cut.
const maxStreamHold = 64 * Overlap

// Write returns the redacted text that is safe to emit so far.
func (s *Stream) Write(chunk string) string {
	s.pending += sanitize(chunk)
	if len(s.pending) <= Overlap {
		return ""
	}
	limit := len(s.pending) - Overlap
	// Never cut inside a PEM block: when the last block that starts before
	// the cut point ends after it (or not yet), cut before the block.
	if begin := strings.LastIndex(s.pending[:limit], "-----BEGIN "); begin >= 0 && pemEnd(s.pending, begin) > limit {
		limit = begin
	}
	cut := strings.LastIndexByte(s.pending[:limit], '\n')
	if cut <= 0 {
		cut = strings.LastIndexFunc(s.pending[:limit], unicode.IsSpace)
	}
	if cut <= 0 {
		// No safe boundary yet; hold the data unless it grows unbounded,
		// then redact everything held as one piece rather than split it.
		if len(s.pending) < maxStreamHold {
			return ""
		}
		out := s.redact(s.pending)
		s.pending = ""
		return out
	}
	out := s.redact(s.pending[:cut+1])
	s.pending = s.pending[cut+1:]
	return out
}

// pemEnd returns the offset just past the END line of the PEM block that
// starts at begin, or len(text)+1 when the block has not ended yet.
func pemEnd(text string, begin int) int {
	end := strings.Index(text[begin:], "-----END ")
	if end < 0 {
		return len(text) + 1
	}
	end += begin + len("-----END ")
	closing := strings.Index(text[end:], "-----")
	if closing < 0 {
		return len(text) + 1
	}
	return end + closing + len("-----")
}

// Close redacts and returns whatever is still held back.
func (s *Stream) Close() string {
	if s.pending == "" {
		return ""
	}
	out := s.redact(s.pending)
	s.pending = ""
	return out
}

// Middleware applies egress processing to every result.
func Middleware(egress broker.EgressProcessor) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			// Progress messages are downstream output too: they reach the
			// caller only through the same redaction, and not at all when
			// the processor cannot scrub them.
			if sink := broker.ProgressSink(ctx); sink != nil {
				scrub, ok := egress.(progressScrubber)
				ctx = broker.WithProgress(ctx, func(p broker.Progress) {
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
	s := &scrubber{level: levelStandard, tuning: p.Tuning}
	return strings.Join(strings.Fields(sanitize(s.document(line))), " ")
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
	if !ok || detail == "" || len(detectInjection(detail)) > 0 {
		return &shown
	}
	shown.Message += ": " + detail
	return &shown
}
