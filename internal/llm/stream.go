package llm

import (
	"bufio"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"strings"

	"airlock/internal/broker"
)

const maxSSELineBytes = 4 << 20

type streamSummary struct {
	redactions int
	signals    []string
	blocked    bool
	usage      tokenUsage
}

// forwardSSEStream reads an OpenAI or Anthropic SSE response stream, feeds all
// assistant delta text through a sliding-window broker.StreamScrubber so secrets
// split across frames are redacted before emission, and flushes cleanly at end
// of stream.
func forwardSSEStream(
	w http.ResponseWriter,
	body io.Reader,
	providerKind string,
	ss broker.StreamScrubber,
) streamSummary {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	var sum streamSummary
	outBytes := 0
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, 64*1024), maxSSELineBytes)

	emitFrame := func(eventName, payload string) {
		if eventName != "" {
			_, _ = fmt.Fprintf(w, "event: %s\n", eventName)
		}
		_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
		if flusher != nil {
			flusher.Flush()
		}
	}

	var currentEvent string
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			currentEvent = ""
			continue
		}
		if ev, ok := strings.CutPrefix(line, "event:"); ok {
			currentEvent = strings.TrimSpace(ev)
			continue
		}
		data, ok := strings.CutPrefix(line, "data:")
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(data)
		if trimmed == "[DONE]" {
			if ss != nil {
				emit, red, sig, blocked := ss.Flush()
				sum.redactions += red
				sum.signals = append(sum.signals, sig...)
				if blocked {
					sum.blocked = true
					emitFrame("", `{"error":{"code":"prompt_injection","message":"response withheld"}}`)
					return sum
				}
				if emit != "" {
					emitFrame(currentEvent, wrapDeltaFrame(providerKind, emit))
				}
			}
			emitFrame("", "[DONE]")
			if sum.usage.OutputTokens == 0 && outBytes > 0 {
				sum.usage.OutputTokens = max((outBytes+3)/4, 1)
				sum.usage.TotalTokens = sum.usage.InputTokens + sum.usage.OutputTokens
			}
			return sum
		}

		var frame map[string]any
		if err := json.Unmarshal([]byte(trimmed), &frame); err != nil {
			emitFrame(currentEvent, trimmed)
			continue
		}
		extractUsageFromFrame(frame, &sum.usage)

		delta, found := extractDeltaText(providerKind, frame)
		if found {
			outBytes += len(delta)
		}
		if !found || ss == nil {
			emitFrame(currentEvent, trimmed)
			continue
		}
		emit, red, sig, blocked := ss.Write(delta)
		sum.redactions += red
		sum.signals = append(sum.signals, sig...)
		if blocked {
			sum.blocked = true
			emitFrame("", `{"error":{"code":"prompt_injection","message":"response withheld"}}`)
			return sum
		}
		if emit != "" {
			emitFrame(currentEvent, replaceDeltaText(providerKind, frame, emit))
		}
	}

	if ss != nil {
		emit, red, sig, blocked := ss.Flush()
		sum.redactions += red
		sum.signals = append(sum.signals, sig...)
		if blocked {
			sum.blocked = true
			emitFrame("", `{"error":{"code":"prompt_injection","message":"response withheld"}}`)
			return sum
		}
		if emit != "" {
			emitFrame("", wrapDeltaFrame(providerKind, emit))
		}
	}
	if sum.usage.OutputTokens == 0 && outBytes > 0 {
		sum.usage.OutputTokens = max((outBytes+3)/4, 1)
		sum.usage.TotalTokens = sum.usage.InputTokens + sum.usage.OutputTokens
	}
	return sum
}

func extractDeltaText(providerKind string, frame map[string]any) (string, bool) {
	if providerKind == KindAnthropic {
		delta, ok := frame["delta"].(map[string]any)
		if !ok {
			return "", false
		}
		text, ok := delta["text"].(string)
		return text, ok
	}
	// OpenAI chat completions: choices[0].delta.content
	choices, ok := frame["choices"].([]any)
	if !ok || len(choices) == 0 {
		return "", false
	}
	c0, ok := choices[0].(map[string]any)
	if !ok {
		return "", false
	}
	delta, ok := c0["delta"].(map[string]any)
	if !ok {
		return "", false
	}
	text, ok := delta["content"].(string)
	return text, ok
}

func replaceDeltaText(providerKind string, frame map[string]any, text string) string {
	if providerKind == KindAnthropic {
		if delta, ok := frame["delta"].(map[string]any); ok {
			delta["text"] = text
		}
	} else if choices, ok := frame["choices"].([]any); ok && len(choices) > 0 {
		if c0, ok := choices[0].(map[string]any); ok {
			if delta, ok := c0["delta"].(map[string]any); ok {
				delta["content"] = text
			}
		}
	}
	raw, err := json.Marshal(frame)
	if err != nil {
		return wrapDeltaFrame(providerKind, text)
	}
	return string(raw)
}

func wrapDeltaFrame(providerKind, text string) string {
	var frame map[string]any
	if providerKind == KindAnthropic {
		frame = map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{"type": "text_delta", "text": text},
		}
	} else {
		frame = map[string]any{
			"choices": []any{
				map[string]any{
					"index": 0,
					"delta": map[string]any{"content": text},
				},
			},
		}
	}
	raw, _ := json.Marshal(frame)
	return string(raw)
}

func extractUsageFromFrame(frame map[string]any, u *tokenUsage) {
	usageMap, ok := frame["usage"].(map[string]any)
	if !ok {
		return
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
