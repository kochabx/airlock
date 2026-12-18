package llm

import (
	"bufio"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
)

const maxSSELineBytes = 4 << 20

type streamSummary struct {
	redactions int
	signals    []string
	blocked    bool
	outcome    string
	reason     string
	usage      tokenUsage
	// readErr is the upstream read error that cut the stream short.
	readErr error
}

// deltaSlot is one place a streamed frame carries incremental model output:
// the text there and how to write governed text back into the frame.
type deltaSlot struct {
	channel string
	text    string
	set     func(string)
}

// channel is one incremental output stream (assistant text, one tool call's
// arguments, thinking): each gets its own sliding-window scrubber so a
// secret split across frames is still caught, without mixing streams.
type channel struct {
	ss       protocol.StreamScrubber
	template map[string]any
	event    string
}

// sseForwarder governs an OpenAI (chat completions, responses) or Anthropic
// SSE stream: every delta goes through a per-channel StreamScrubber, every
// other string through ScrubText, and frames are re-emitted with newlines
// escaped.
type sseForwarder struct {
	ctx      context.Context
	w        http.ResponseWriter
	flusher  http.Flusher
	scrub    protocol.ContentScrubber
	opts     protocol.TextScrubOptions
	scrubDoc func(ctx context.Context, v any) (any, int, []string, bool, error)
	channels map[string]*channel
	order    []string
	sum      streamSummary
	outBytes int
}

func forwardSSEStream(
	ctx context.Context,
	w http.ResponseWriter,
	body io.Reader,
	scrub protocol.ContentScrubber,
	opts protocol.TextScrubOptions,
	scrubDoc func(ctx context.Context, v any) (any, int, []string, bool, error),
) streamSummary {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	f := &sseForwarder{ctx: ctx, w: w, scrub: scrub, opts: opts, scrubDoc: scrubDoc, channels: map[string]*channel{}}
	f.flusher, _ = w.(http.Flusher)
	f.run(body)
	if f.sum.usage.OutputTokens == 0 && f.outBytes > 0 {
		f.sum.usage.OutputTokens = max((f.outBytes+3)/4, 1)
		f.sum.usage.TotalTokens = f.sum.usage.InputTokens + f.sum.usage.OutputTokens
	}
	return f.sum
}

func (f *sseForwarder) emit(event, payload string) {
	_ = protocol.WriteSSEData(f.w, event, payload)
	if f.flusher != nil {
		f.flusher.Flush()
	}
}

func (f *sseForwarder) withhold(outcome, reason string) {
	f.sum.blocked = true
	f.sum.outcome, f.sum.reason = outcome, reason
	f.emit("", `{"error":{"code":"`+reason+`","message":"response withheld"}}`)
}

func (f *sseForwarder) note(red int, sig []string, blocked bool) bool {
	f.sum.redactions += red
	f.sum.signals = append(f.sum.signals, sig...)
	if blocked {
		f.withhold(protocol.EgressWithhold(f.ctx))
	}
	return blocked
}

func (f *sseForwarder) run(body io.Reader) {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, 64*1024), maxSSELineBytes)
	var event string
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			event = ""
			continue
		}
		if ev, ok := strings.CutPrefix(line, "event:"); ok {
			event = strings.TrimSpace(ev)
			continue
		}
		data, ok := strings.CutPrefix(line, "data:")
		if !ok {
			continue // comments, id:, retry: carry nothing to govern
		}
		data = strings.TrimSpace(data)
		if data == "[DONE]" {
			if f.flushAll() {
				return
			}
			f.emit("", "[DONE]")
			return
		}
		if f.frame(event, data) {
			return
		}
	}
	if err := scanner.Err(); err != nil {
		f.sum.readErr = err
		if !f.flushAll() {
			f.emit("", `{"error":{"code":"provider_error","message":"upstream stream interrupted"}}`)
		}
		return
	}
	f.flushAll()
}

// frame governs one data payload and reports whether the stream must end.
func (f *sseForwarder) frame(event, data string) bool {
	var doc map[string]any
	if err := json.Unmarshal([]byte(data), &doc); err != nil {
		// Not JSON: govern it as text through its own stream window.
		return f.rawText(event, data)
	}
	extractUsageFromFrame(doc, &f.sum.usage)
	slots := deltaSlots(doc)
	if f.scrub == nil {
		for _, s := range slots {
			f.outBytes += len(s.text)
		}
		f.emit(event, data)
		return false
	}
	// Strings outside the delta slots (complete messages, tool names,
	// error text, response.completed output) are scrubbed whole.
	for _, s := range slots {
		s.set("")
	}
	governed, red, sig, blocked, err := f.scrubDoc(f.ctx, doc)
	if err != nil {
		f.withhold(broker.OutcomeDownstreamError, "stream_governance_error")
		return true
	}
	if f.note(red, sig, blocked) {
		return true
	}
	doc, _ = governed.(map[string]any)
	if doc == nil {
		f.withhold(broker.OutcomeDownstreamError, "stream_governance_error")
		return true
	}
	// Re-resolve the slots on the governed copy and feed their deltas.
	fresh := deltaSlots(doc)
	if len(fresh) != len(slots) {
		f.withhold(broker.OutcomeDownstreamError, "stream_governance_error")
		return true
	}
	for i, s := range fresh {
		s.text = slots[i].text
		f.outBytes += len(s.text)
		ch, err := f.channelFor(s.channel, event, doc)
		if err != nil {
			f.withhold(broker.OutcomeDownstreamError, "stream_governance_error")
			return true
		}
		out, red, sig, blocked := ch.ss.Write(s.text)
		if f.note(red, sig, blocked) {
			return true
		}
		s.set(out)
	}
	// The frame goes out even when its delta is held back: it may carry
	// the tool name, ids or a finish reason the client needs in order.
	raw, err := json.Marshal(doc)
	if err != nil {
		f.withhold(broker.OutcomeDownstreamError, "stream_governance_error")
		return true
	}
	f.emit(event, string(raw))
	return false
}

// rawText governs a non-JSON payload through the "raw" channel.
func (f *sseForwarder) rawText(event, text string) bool {
	f.outBytes += len(text)
	if f.scrub == nil {
		f.emit(event, text)
		return false
	}
	ch, err := f.channelFor("raw", event, nil)
	if err != nil {
		f.withhold(broker.OutcomeDownstreamError, "stream_governance_error")
		return true
	}
	out, red, sig, blocked := ch.ss.Write(text)
	if f.note(red, sig, blocked) {
		return true
	}
	if out != "" {
		f.emit(event, out)
	}
	return false
}

func (f *sseForwarder) channelFor(name, event string, doc map[string]any) (*channel, error) {
	if ch := f.channels[name]; ch != nil {
		if doc != nil {
			if ch.template == nil {
				ch.template = template(doc)
			}
			ch.event = event
		}
		return ch, nil
	}
	if len(f.channels) >= 256 {
		return nil, errors.New("too many SSE stream channels")
	}
	ss, err := f.scrub.NewStreamScrubber(f.ctx, f.opts)
	if err != nil {
		return nil, err
	}
	if ss == nil {
		return nil, errors.New("stream scrubber unavailable")
	}
	ch := &channel{ss: ss, event: event}
	if doc != nil {
		ch.template = template(doc)
	}
	f.channels[name] = ch
	f.order = append(f.order, name)
	return ch, nil
}

// template keeps a frame to carry a channel's held-back tail at the end.
func template(doc map[string]any) map[string]any {
	t := deepClone(doc).(map[string]any)
	delete(t, "usage")
	return t
}

// flushAll releases every channel's held-back text; true means withheld.
func (f *sseForwarder) flushAll() bool {
	for _, name := range f.order {
		ch := f.channels[name]
		out, red, sig, blocked := ch.ss.Flush()
		if f.note(red, sig, blocked) {
			return true
		}
		if out == "" {
			continue
		}
		if ch.template == nil {
			f.emit(ch.event, out)
			continue
		}
		slots := deltaSlots(ch.template)
		for _, s := range slots {
			if s.channel == name {
				s.set(out)
			} else {
				s.set("")
			}
		}
		raw, err := json.Marshal(ch.template)
		if err != nil {
			f.withhold(broker.OutcomeDownstreamError, "stream_governance_error")
			return true
		}
		f.emit(ch.event, string(raw))
	}
	return false
}

// deltaSlots finds the incremental output fields of a streamed frame:
//
//   - OpenAI chat: choices[i].delta.{content, reasoning_content, refusal,
//     tool_calls[j].function.arguments}
//   - OpenAI responses: {type: response.*.delta, delta: "..."}
//   - Anthropic: delta.{text, partial_json, thinking}
func deltaSlots(doc map[string]any) []deltaSlot {
	var out []deltaSlot
	strField := func(channel string, m map[string]any, key string) {
		if s, ok := m[key].(string); ok {
			out = append(out, deltaSlot{channel: channel, text: s, set: func(v string) { m[key] = v }})
		}
	}
	if choices, ok := doc["choices"].([]any); ok {
		for i, c := range choices {
			cm, _ := c.(map[string]any)
			delta, _ := cm["delta"].(map[string]any)
			if delta == nil {
				continue
			}
			idx := strconv.Itoa(i)
			if v, ok := cm["index"].(float64); ok {
				idx = strconv.Itoa(int(v))
			}
			strField("choice:"+idx+":content", delta, "content")
			strField("choice:"+idx+":reasoning", delta, "reasoning_content")
			strField("choice:"+idx+":refusal", delta, "refusal")
			calls, _ := delta["tool_calls"].([]any)
			for j, tc := range calls {
				tm, _ := tc.(map[string]any)
				fn, _ := tm["function"].(map[string]any)
				if fn == nil {
					continue
				}
				tidx := strconv.Itoa(j)
				if v, ok := tm["index"].(float64); ok {
					tidx = strconv.Itoa(int(v))
				}
				strField("choice:"+idx+":tool:"+tidx, fn, "arguments")
			}
		}
	}
	if typ, _ := doc["type"].(string); strings.HasPrefix(typ, "response.") && strings.HasSuffix(typ, ".delta") {
		key := typ
		if v, ok := doc["output_index"].(float64); ok {
			key += ":" + strconv.Itoa(int(v))
		}
		if v, ok := doc["content_index"].(float64); ok {
			key += ":" + strconv.Itoa(int(v))
		}
		strField(key, doc, "delta")
	}
	if delta, ok := doc["delta"].(map[string]any); ok {
		idx := "0"
		if v, ok := doc["index"].(float64); ok {
			idx = strconv.Itoa(int(v))
		}
		strField("block:"+idx+":text", delta, "text")
		strField("block:"+idx+":json", delta, "partial_json")
		strField("block:"+idx+":thinking", delta, "thinking")
	}
	return out
}

func deepClone(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := maps.Clone(val)
		for k, item := range out {
			out[k] = deepClone(item)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = deepClone(item)
		}
		return out
	}
	return v
}

func extractUsageFromFrame(frame map[string]any, u *tokenUsage) {
	usageMap, ok := frame["usage"].(map[string]any)
	if !ok {
		// Responses API carries usage on response.completed.
		if resp, ok := frame["response"].(map[string]any); ok {
			usageMap, ok = resp["usage"].(map[string]any)
			if !ok {
				return
			}
		} else {
			return
		}
	}
	if v := toInt(usageMap["prompt_tokens"]); v > 0 {
		u.InputTokens = v
	}
	if v := toInt(usageMap["input_tokens"]); v > 0 {
		u.InputTokens = v
	}
	if v := toInt(usageMap["completion_tokens"]); v > 0 {
		u.OutputTokens = v
	}
	if v := toInt(usageMap["output_tokens"]); v > 0 {
		u.OutputTokens = v
	}
	if v := toInt(usageMap["total_tokens"]); v > 0 {
		u.TotalTokens = v
	} else if u.InputTokens+u.OutputTokens > 0 {
		u.TotalTokens = u.InputTokens + u.OutputTokens
	}
}

func toInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	}
	return 0
}
