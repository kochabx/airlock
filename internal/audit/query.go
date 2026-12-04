package audit

import (
	"bufio"
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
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
		raw := bytes.TrimSpace(scanner.Bytes())
		if len(raw) == 0 || raw[0] != '{' {
			continue
		}
		// Cheap prefilter: a trace ID always appears verbatim in its line.
		if q.TraceID != "" && !bytes.Contains(raw, []byte(q.TraceID)) {
			continue
		}
		var probe struct {
			Event jsontext.Value `json:"event"`
		}
		value := jsontext.Value(raw)
		if json.Unmarshal(raw, &probe) == nil && len(probe.Event) > 0 && probe.Event.Kind() == '{' {
			value = probe.Event // hash-chained record
		}
		var event Event
		if json.Unmarshal(value, &event) != nil || event.TraceID == "" {
			continue
		}
		if !q.match(event) {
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

// MaxLineBytes bounds one JSONL record (audit event or decision log line).
const MaxLineBytes = 16 << 20

// NewLineScanner reads JSONL records of up to MaxLineBytes.
func NewLineScanner(r io.Reader) *bufio.Scanner {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 1<<20), MaxLineBytes)
	return scanner
}
