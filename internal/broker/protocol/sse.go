package protocol

import (
	"bufio"
	"errors"
	"io"
	"strings"
)

// ErrSSEEventTooLarge is returned by ReadSSE when a single event's accumulated
// data payload exceeds maxEventBytes.
var ErrSSEEventTooLarge = errors.New("sse event exceeds maximum size")

// ReadSSE reads Server-Sent Events from body, accumulating multi-line data:
// fields until a blank-line event boundary (or EOF). Returning false from
// onEvent stops reading early without an error.
func ReadSSE(body io.Reader, maxLineBytes, maxEventBytes int, onEvent func(event, data string) bool) error {
	if maxLineBytes <= 0 {
		maxLineBytes = 256 * 1024
	}
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, min(64*1024, maxLineBytes)), maxLineBytes)
	var event string
	var dataLines []string
	dataBytes := 0
	flush := func() bool {
		if len(dataLines) == 0 {
			return true
		}
		payload := strings.Join(dataLines, "\n")
		dataLines = dataLines[:0]
		dataBytes = 0
		ev := event
		event = ""
		return onEvent(ev, payload)
	}
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if !flush() {
				return nil
			}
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
		chunk := strings.TrimPrefix(data, " ")
		if maxEventBytes > 0 && dataBytes+len(chunk)+1 > maxEventBytes {
			return ErrSSEEventTooLarge
		}
		dataBytes += len(chunk) + 1
		dataLines = append(dataLines, chunk)
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	flush()
	return nil
}
