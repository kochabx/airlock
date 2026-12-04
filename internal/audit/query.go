package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"slices"
	"time"
)

// Query selects audit events; empty fields match everything.
type Query struct {
	TraceID, Tool, Subject, Outcome, PlanID string
	Since, Until                            time.Time
	// Limit stops after this many matches (0: no limit).
	Limit int
}

func (q Query) match(e Event) bool {
	return (q.TraceID == "" || e.TraceID == q.TraceID) && (q.Tool == "" || e.Tool == q.Tool) &&
		(q.Subject == "" || e.Principal == q.Subject) && (q.Outcome == "" || e.Result == q.Outcome) &&
		(q.PlanID == "" || e.PlanID == q.PlanID) &&
		(q.Since.IsZero() || !e.Time.Before(q.Since)) && (q.Until.IsZero() || e.Time.Before(q.Until))
}

// Search streams a JSONL audit file (plain or hash-chained) and calls emit
// with each matching event and its raw JSON, in file order. Lines that are
// not audit events are skipped. It does not verify the chain; use Verify.
func Search(r io.Reader, q Query, emit func(Event, jsontext.Value) error) (matched int, err error) {
	scanner := NewLineScanner(r)
	for scanner.Scan() {
		event, value, ok := q.parse(scanner.Bytes())
		if !ok {
			continue
		}
		if err := emit(event, bytes.Clone(value)); err != nil {
			return matched, err
		}
		matched++
		if q.Limit > 0 && matched >= q.Limit {
			break
		}
	}
	return matched, scanner.Err()
}

// parse decodes one JSONL line (plain or hash-chained) and reports whether
// it is an audit event that q matches. value aliases line.
func (q Query) parse(line []byte) (Event, jsontext.Value, bool) {
	raw := bytes.TrimSpace(line)
	if len(raw) == 0 || raw[0] != '{' {
		return Event{}, nil, false
	}
	// Cheap prefilter: a trace ID always appears verbatim in its line.
	if q.TraceID != "" && !bytes.Contains(raw, []byte(q.TraceID)) {
		return Event{}, nil, false
	}
	var probe struct {
		Event jsontext.Value `json:"event"`
	}
	value := jsontext.Value(raw)
	if json.Unmarshal(raw, &probe) == nil && len(probe.Event) > 0 && probe.Event.Kind() == '{' {
		value = probe.Event // hash-chained record
	}
	var event Event
	if json.Unmarshal(value, &event) != nil || event.TraceID == "" || !q.match(event) {
		return Event{}, nil, false
	}
	return event, value, true
}

// searchChunk is how much SearchNewest reads from the file at a time.
var searchChunk int64 = 64 << 10

// SearchNewest returns the newest events that q matches, at most q.Limit
// (0: all), in file order. It reads the file backwards from its end and
// stops once it has enough, so a query for recent events does not scan the
// whole log. It checks ctx between chunks.
func SearchNewest(ctx context.Context, r io.ReaderAt, size int64, q Query) ([]Event, error) {
	var found []Event
	full := func() bool { return q.Limit > 0 && len(found) >= q.Limit }
	visit := func(line []byte) {
		if event, _, ok := q.parse(line); ok {
			found = append(found, event)
		}
	}
	// partial holds the start of the file side's line in progress: the bytes
	// after the last chunk boundary up to the first newline seen so far.
	var partial []byte
	for offset := size; offset > 0 && !full(); {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n := min(searchChunk, offset)
		offset -= n
		buf := make([]byte, int(n)+len(partial))
		if _, err := r.ReadAt(buf[:n], offset); err != nil && err != io.EOF {
			return nil, err
		}
		copy(buf[n:], partial)
		first := bytes.IndexByte(buf, '\n')
		if first < 0 {
			if len(buf) > MaxLineBytes {
				return nil, bufio.ErrTooLong
			}
			partial = buf
			continue
		}
		for end := len(buf); end > first && !full(); {
			start := bytes.LastIndexByte(buf[first+1:end], '\n') + first + 2
			visit(buf[start:end])
			end = start - 1
		}
		partial = buf[:first]
	}
	if !full() {
		visit(partial)
	}
	slices.Reverse(found)
	return found, nil
}

// MaxLineBytes bounds one JSONL record (audit event or decision log line).
const MaxLineBytes = 16 << 20

// NewLineScanner reads JSONL records of up to MaxLineBytes.
func NewLineScanner(r io.Reader) *bufio.Scanner {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 1<<20), MaxLineBytes)
	return scanner
}
