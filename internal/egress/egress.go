// Package egress governs everything a downstream returns before an agent sees
// it, in five stages: structure-aware redaction, content DLP, session
// pseudonymization, prompt-injection hardening, and budget truncation.
package egress

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
)

const (
	defaultMaxBytes        = 65536
	defaultMaxLines        = 200
	maxJSONInspectionBytes = 1 << 20
)

func jsonUnmarshal(text string, out *any) error {
	return json.Unmarshal([]byte(text), out, broker.PreserveJSONNumbers)
}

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
	inlineBytes := limits.MaxBytes
	if inlineBytes <= 0 {
		inlineBytes = defaultMaxBytes
	}
	if limits.MaxTokens > 0 {
		inlineBytes = min(inlineBytes, limits.MaxTokens*bytesPerToken)
	}
	inlineLines := limits.MaxLines
	if inlineLines <= 0 {
		inlineLines = defaultMaxLines
	}
	value, structured, err := decodeResultJSON(raw, encoded, encodeErr)
	if err != nil {
		return nil, err
	}

	var data string
	var signals []string
	var truncated bool
	var jsonBudget *broker.InlineBudget
	if structured {
		value = s.value(sanitizeJSONKeys(value))
		data, err = jsonMarshal(value)
		if err != nil {
			return nil, broker.Reject(broker.OutcomeDownstreamError, "tool response could not be encoded for redaction")
		}
		if len(data) > maxJSONInspectionBytes {
			return nil, broker.Deny(broker.OutcomeDownstreamError, broker.ReasonResponseTooLarge, "sanitized JSON exceeds inspection limit; narrow the query")
		}
		if (o.MaxOutputBytes > 0 && len(data) > o.MaxOutputBytes) ||
			(o.MaxOutputLines > 0 && strings.Count(data, "\n")+1 > o.MaxOutputLines) {
			return nil, broker.Deny(broker.OutcomeDownstreamError, broker.ReasonResponseTooLarge, "JSON result exceeds output policy; narrow the query")
		}
		canDefer := call.AllowDeferredJSON && call.Binding.Access == broker.AccessRead && !call.Executing
		if !canDefer && len(data) > inlineBytes {
			return nil, broker.Deny(broker.OutcomeDownstreamError, broker.ReasonResponseTooLarge, "JSON result exceeds inline budget; narrow the query")
		}
		signals = scanInjection(data)
		jsonBudget = &broker.InlineBudget{MaxBytes: inlineBytes, MaxLines: inlineLines}
	} else {
		maxBytes := tighter(inlineBytes, o.MaxOutputBytes)
		maxLines := tighter(inlineLines, o.MaxOutputLines)
		data, signals, truncated = s.scrubTextResult(raw.Content, maxBytes, maxLines)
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
	// Keep the model-facing payload unwrapped; Airlock metadata goes into
	// Result.Metadata (surfaced via MCP _meta.airlock) and PostCall hooks
	// still receive the combined envelope map.
	call.EstimatedTokens = (len(data) + bytesPerToken - 1) / bytesPerToken
	meta := map[string]any{
		"kind":    "untrusted_tool_output",
		"tool":    call.Binding.Name,
		"traceId": call.TraceID,
	}
	if s.count > 0 {
		meta["redactionsApplied"] = s.count
	}
	if truncated {
		meta["truncated"] = true
	}
	if len(signals) > 0 {
		meta["injectionSuspected"] = true
	}
	if len(p.Hooks) > 0 {
		hookPayload := maps.Clone(meta)
		hookPayload["data"] = data
		for _, hook := range p.Hooks {
			if err := hook.PostCall(ctx, call.Binding.Name, hookPayload); err != nil {
				return nil, broker.Reject(broker.OutcomeHookRejected, "plugin withheld tool response")
			}
		}
	}
	if p.Observe {
		responseBytes.Record(ctx, int64(len(data)), metric.WithAttributes(attribute.String("phase", "returned")))
	}
	var sanitizedJSON *broker.SanitizedJSON
	var resultData any = data
	if structured {
		sanitizedJSON = &broker.SanitizedJSON{Value: value, Encoded: jsontext.Value(data)}
		resultData = value
	}
	return &broker.Result{
		SanitizedJSON:     sanitizedJSON,
		Data:              resultData,
		Metadata:          meta,
		JSONBudget:        jsonBudget,
		Text:              data,
		Content:           []string{data},
		Truncated:         truncated,
		RedactionsApplied: s.count,
		Outcome:           raw.Outcome,
		Trusted:           true,
	}, nil
}

// decodeResultJSON prefers structured MCP content over its text rendering.
func decodeResultJSON(raw *broker.Result, encoded string, encodeErr error) (any, bool, error) {
	var value any
	if raw.Data != nil {
		if encodeErr != nil || len(encoded) > maxJSONInspectionBytes || jsonUnmarshal(encoded, &value) != nil {
			return nil, false, broker.Reject(broker.OutcomeDownstreamError, "JSON result cannot be inspected; narrow the query")
		}
		return value, true, nil
	}
	if len(raw.Content) != 1 {
		return nil, false, nil
	}
	text := strings.TrimSpace(raw.Content[0])
	if !strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "[") {
		return nil, false, nil
	}
	if len(text) > maxJSONInspectionBytes {
		return nil, false, broker.Reject(broker.OutcomeDownstreamError, "JSON result exceeds inspection limit; narrow the query")
	}
	if jsonUnmarshal(text, &value) != nil {
		return nil, false, nil
	}
	return value, true, nil
}

func (s *scrubber) scrubTextResult(content []string, maxBytes, maxLines int) (string, []string, bool) {
	window := max(4*maxBytes, minScanWindow)
	parts := make([]string, 0, len(content))
	sampled := false
	for _, text := range content {
		text, cut := headTail(text, window)
		sampled = sampled || cut
		// Strip control characters before redacting each part as a whole,
		// so split escape sequences and multiline credentials are detected.
		parts = append(parts, s.document(sanitize(text)))
	}

	data := sanitize(strings.Join(parts, "\n"))
	signals := detectInjection(data)
	data, truncated := budget(data, maxBytes, maxLines)
	if truncated {
		// The budget can retain error lines from the middle of the response,
		// outside the initial detector's scan window.
		signals = mergeSignals(signals, detectInjection(data))
	}
	return data, signals, truncated || sampled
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
		tail = tail[afterRune(tail, j):]
	default:
		tail = ""
	}
	return head + "\n... [" + strconv.Itoa(
		len(text)-len(head)-len(tail),
	) + " bytes omitted before redaction] ...\n" + tail, true
}

// sanitizedCopy deep-copies generic JSON data (what a decoder produces)
// with every key and string sanitized, so redaction can rewrite it in place
// without touching the caller's value. ok is false for any other type.
func sanitizeJSONKeys(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for _, key := range slices.Sorted(maps.Keys(v)) {
			out[sanitize(key)] = sanitizeJSONKeys(v[key])
		}
		return out
	case []any:
		for i, item := range v {
			v[i] = sanitizeJSONKeys(item)
		}
	}
	return value
}

// afterRune is the offset just past the rune that starts at i.
func afterRune(s string, i int) int {
	_, width := utf8.DecodeRuneInString(s[i:])
	return i + width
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
