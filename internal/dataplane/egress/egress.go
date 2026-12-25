// Package egress governs everything a downstream returns before an agent sees
// it, in five stages: structure-aware redaction, content DLP, session
// pseudonymization, prompt-injection hardening, and budget truncation.
package egress

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/dataplane/dlp"
	"log/slog"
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
	Observe      bool
	Limits       func(ctx context.Context, kind, name string) Limits
	Hooks        []PostCallHook
	Salts        broker.SaltStore
	Engine       *dlp.Engine
	PseudonymTTL time.Duration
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
	engine := p.engine()
	if !engine.HasProfile(o.RedactProfile) {
		return nil, broker.Deny(broker.OutcomeRejected, "redact_profile_unknown", "response withheld by egress policy")
	}
	s := &scrubber{engine: engine, opts: dlp.Options{Profile: o.RedactProfile, Fields: limits.Fields,
		Normalize: sanitize}, ctx: ctx, observe: p.Observe, call: call}
	if o.Pseudonymize || p.Salts != nil && engine.NeedsPseudonyms(s.opts) {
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
		var salt []byte
		var err error
		if store, ok := p.Salts.(interface {
			SaltWithTTL(context.Context, string, time.Duration) ([]byte, error)
		}); ok && p.PseudonymTTL > 0 {
			salt, err = store.SaltWithTTL(ctx, session, p.PseudonymTTL)
		} else {
			salt, err = p.Salts.Salt(ctx, session)
		}
		if err != nil {
			return nil, broker.Deny(
				broker.OutcomeRejected,
				"pseudonymize_unavailable",
				"response withheld by egress policy",
			)
		}
		s.opts.Pseudonymize = dlp.NewPseudonymizer(salt)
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
	s.call = nil
	if len(message) > 16*maxProgressMessage || len(message) > 4*maxProgressMessage && !strings.ContainsAny(message, " \n\t") {
		return "", false
	}
	// One line: progress is a status, not a log stream.
	//nolint:contextcheck // The scrubber already holds the request context.
	out, _ := budget(strings.Join(strings.Fields(sanitize(s.document(sanitize(message)))), " "), maxProgressMessage, 1)
	if s.withheld || len(detectInjection(out)) > 0 {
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
	if raw.Trusted {
		if p.Observe {
			var size int
			if raw.Data != nil {
				if encoded, err := jsonMarshal(raw.Data); err == nil {
					size = len(encoded)
				}
			}
			for _, part := range raw.Content {
				size += len(part)
			}
			responseBytes.Record(ctx, int64(size), metric.WithAttributes(attribute.String("phase", "raw")))
		}
		return raw, nil
	}
	var encoded string
	var encodeErr error
	var value any
	var structured bool
	if raw.Data != nil {
		if !p.Observe {
			if copied, size, ok := sanitizeGenericJSON(raw.Data, maxJSONInspectionBytes); ok {
				value = copied
				structured = true
				_ = size
			} else if size > maxJSONInspectionBytes {
				return nil, broker.Reject(broker.OutcomeDownstreamError, "JSON result cannot be inspected; narrow the query")
			}
		}
		if !structured {
			encoded, encodeErr = jsonMarshal(raw.Data)
			if p.Observe {
				bytes := len(encoded)
				for _, part := range raw.Content {
					bytes += len(part)
				}
				responseBytes.Record(ctx, int64(bytes), metric.WithAttributes(attribute.String("phase", "raw")))
			}
		}
	} else if p.Observe {
		bytes := 0
		for _, part := range raw.Content {
			bytes += len(part)
		}
		responseBytes.Record(ctx, int64(bytes), metric.WithAttributes(attribute.String("phase", "raw")))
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
	if !structured {
		value, structured, err = decodeResultJSON(raw, encoded, encodeErr)
		if err != nil {
			return nil, err
		}
		if structured {
			value = sanitizeJSONKeys(value)
		}
	}

	var data string
	var signals []string
	var truncated bool
	var jsonBudget *broker.InlineBudget
	if structured {
		//nolint:contextcheck // The scrubber already holds the request context.
		value = s.value(value)
		if s.withheld {
			return nil, dlpWithheld()
		}
		data, err = jsonMarshal(value)
		if err != nil {
			return nil, broker.Reject(broker.OutcomeDownstreamError, "tool response could not be encoded for redaction")
		}
		if len(data) > maxJSONInspectionBytes {
			return nil, broker.Deny(broker.OutcomeDownstreamError, broker.ReasonResponseTooLarge,
				"sanitized JSON exceeds inspection limit; narrow the query")
		}
		if (o.MaxOutputBytes > 0 && len(data) > o.MaxOutputBytes) ||
			(o.MaxOutputLines > 0 && strings.Count(data, "\n")+1 > o.MaxOutputLines) {
			return nil, broker.Deny(broker.OutcomeDownstreamError, broker.ReasonResponseTooLarge,
				"JSON result exceeds output policy; narrow the query")
		}
		canDefer := call.AllowDeferredJSON && call.Binding.Access == broker.AccessRead && !call.Executing
		if !canDefer && len(data) > inlineBytes {
			return nil, broker.Deny(broker.OutcomeDownstreamError, broker.ReasonResponseTooLarge,
				"JSON result exceeds inline budget; narrow the query")
		}
		signals = detectInjection(data)
		jsonBudget = &broker.InlineBudget{MaxBytes: inlineBytes, MaxLines: inlineLines}
	} else {
		maxBytes := tighter(inlineBytes, o.MaxOutputBytes)
		maxLines := tighter(inlineLines, o.MaxOutputLines)
		//nolint:contextcheck // The scrubber already holds the request context.
		data, signals, truncated = s.scrubTextResult(raw.Content, maxBytes, maxLines)
	}
	if s.withheld {
		return nil, dlpWithheld()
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
		return nil, false, nil //nolint:nilerr // A JSON-like text result still goes through text inspection.
	}
	return value, true, nil
}

func (s *scrubber) scrubTextResult(content []string, maxBytes, maxLines int) (string, []string, bool) {
	window := max(4*maxBytes, minScanWindow)
	parts := make([]string, 0, len(content))
	sampled := false
	for _, text := range content {
		if len(text) > 64*window {
			s.withheld = true
			return "", nil, false
		}
		text, cut := headTail(sanitize(text), window)
		sampled = sampled || cut
		parts = append(parts, s.document(text))
	}

	var data string
	if len(parts) == 1 {
		data = parts[0]
	} else if len(parts) > 1 {
		data = sanitize(strings.Join(parts, "\n"))
	}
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

// sanitizeGenericJSON deep-copies and sanitizes generic JSON values in a
// single pass while tracking a conservative encoded-size bound. It returns
// ok=false if v contains non-generic Go types or exceeds limit.
func sanitizeGenericJSON(v any, limit int) (any, int, bool) {
	size := 0
	out, ok := walkSanitizeGeneric(v, &size, limit)
	return out, size, ok
}

func walkSanitizeGeneric(value any, size *int, limit int) (any, bool) {
	switch v := value.(type) {
	case map[string]any:
		*size += 2 // {}
		if *size > limit {
			return nil, false
		}
		out := make(map[string]any, len(v))
		first := true
		for key, item := range v {
			if !first {
				*size++ // ,
			}
			first = false
			clean := sanitize(key)
			*size += len(clean) + 3 // "key":
			if *size > limit {
				return nil, false
			}
			if _, exists := out[clean]; exists {
				// Key collision after sanitization: rebuild in deterministic key order.
				clear(out)
				for _, k := range slices.Sorted(maps.Keys(v)) {
					copied, ok := walkSanitizeGeneric(v[k], size, limit)
					if !ok {
						return nil, false
					}
					out[sanitize(k)] = copied
				}
				return out, true
			}
			copied, ok := walkSanitizeGeneric(item, size, limit)
			if !ok {
				return nil, false
			}
			out[clean] = copied
		}
		return out, true
	case []any:
		*size += 2 // []
		if *size > limit {
			return nil, false
		}
		out := make([]any, len(v))
		for i, item := range v {
			if i > 0 {
				*size++ // ,
			}
			copied, ok := walkSanitizeGeneric(item, size, limit)
			if !ok {
				return nil, false
			}
			out[i] = copied
		}
		return out, true
	case string:
		clean := sanitize(v)
		*size += len(clean) + 2
		return clean, *size <= limit
	case bool:
		*size += 5
		return v, *size <= limit
	case nil:
		*size += 4
		return nil, *size <= limit
	case float64, int, int64, uint64:
		*size += 20
		return v, *size <= limit
	case jsontext.Value:
		*size += len(v)
		return v.Clone(), *size <= limit
	default:
		return nil, false
	}
}

// sanitizedCopy deep-copies generic JSON data (what a decoder produces)
// with every key and string sanitized, so redaction can rewrite it in place
// without touching the caller's value. ok is false for any other type.
func sanitizeJSONKeys(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			clean := sanitize(key)
			if _, exists := out[clean]; exists {
				// Key collision after sanitization: rebuild in deterministic key order.
				clear(out)
				for _, k := range slices.Sorted(maps.Keys(v)) {
					out[sanitize(k)] = sanitizeJSONKeys(v[k])
				}
				return out
			}
			out[clean] = sanitizeJSONKeys(item)
		}
		return out
	case string:
		return sanitize(v)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = sanitizeJSONKeys(item)
		}
		return out
	}
	return value
}

// afterRune is the offset just past the rune that starts at i.
func afterRune(s string, i int) int {
	_, width := utf8.DecodeRuneInString(s[i:])
	return i + width
}

func (p Processor) engine() *dlp.Engine {
	if p.Engine != nil {
		return p.Engine
	}
	return dlp.DefaultEngine()
}

type scrubber struct {
	call     *broker.Call
	engine   *dlp.Engine
	opts     dlp.Options
	ctx      context.Context
	observe  bool
	count    int
	withheld bool
}

var dlpFindings, _ = otel.Meter("airlock/dlp").Int64Counter("airlock.dlp.findings")

func (s *scrubber) record(r dlp.Report) {
	protocol.RecordDLPFindings(s.ctx, r.RuleCounts)
	if r.Withheld {
		reason := protocol.DLPPolicyWithheld
		switch {
		case r.RuleCounts["stream.limit"] > 0:
			reason = protocol.DLPStreamLimit
		case r.RuleCounts["stream.boundary"] > 0:
			reason = protocol.DLPStreamBoundary
		}
		protocol.RecordDLPWithhold(s.ctx, reason)
	}
	if s.call != nil && len(r.RuleCounts) > 0 {
		if s.call.DLPFindings == nil {
			s.call.DLPFindings = make(map[string]int)
		}
		for id, count := range r.RuleCounts {
			s.call.DLPFindings[id] += count
		}
	}
	s.count += r.Redactions
	s.withheld = s.withheld || r.Withheld
	for _, finding := range r.Findings {
		if s.observe {
			dlpFindings.Add(s.ctx, 1, metric.WithAttributes(attribute.String("rule", finding.RuleID),
				attribute.String("infoType", finding.InfoType), attribute.String("action", string(finding.Action))))
		}
	}
	if len(r.Findings) > 0 {
		slog.DebugContext(cmp.Or(s.ctx, context.Background()), "egress DLP inspection", "ruleCounts", r.RuleCounts,
			"redactions", r.Redactions, "audited", r.Audited, "withheld", r.Withheld)
	}
}

func (s *scrubber) document(text string) string {
	out, r := s.engine.ScanDocument(text, s.opts)
	s.record(r)
	return out
}

func (s *scrubber) value(value any) any {
	out, r := s.engine.ScanValue(value, s.opts)
	s.record(r)
	return out
}

func dlpWithheld() error {
	return broker.Deny(broker.OutcomeDLPWithheld, broker.OutcomeDLPWithheld, "response withheld by egress policy")
}
