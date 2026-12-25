package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"github.com/kochabx/airlock/internal/broker"
	"io"
	"slices"
	"time"
)

// Search streams a JSONL audit file (plain or hash-chained) and calls emit
// with each matching event and its raw JSON, in file order. Lines that are
// not audit events are skipped. It does not verify the chain; use Verify.
func Search(r io.Reader, q broker.AuditQuery, emit func(Event, jsontext.Value) error) (matched int, err error) {
	scanner := NewLineScanner(r)
	for scanner.Scan() {
		event, value, ok := parse(q, scanner.Bytes())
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
func parse(q broker.AuditQuery, line []byte) (Event, jsontext.Value, bool) {
	raw := bytes.TrimSpace(line)
	if len(raw) == 0 || raw[0] != '{' {
		return Event{}, nil, false
	}
	if !prefilter(q, raw) {
		return Event{}, nil, false
	}
	var record struct {
		Event
		Chained jsontext.Value `json:"event"`
	}
	if json.Unmarshal(raw, &record) != nil {
		return Event{}, nil, false
	}
	event, value := record.Event, jsontext.Value(raw)
	if record.Chained.Kind() == '{' {
		value = record.Chained
		event = Event{}
		if json.Unmarshal(value, &event) != nil {
			return Event{}, nil, false
		}
	}
	if event.TraceID == "" || !q.Match(event) {
		return Event{}, nil, false
	}
	return event, value, true
}

// prefilter rejects a line that cannot match q without decoding it: an
// unescaped line must contain the bytes of each exact-match field value.
func prefilter(q broker.AuditQuery, raw []byte) bool {
	for _, want := range [...]string{q.TraceID, q.PlanID, q.Tool, q.Subject, q.Outcome} {
		if verbatim(want) && !bytes.Contains(raw, []byte(want)) {
			return bytes.IndexByte(raw, '\\') >= 0
		}
	}
	return true
}

// verbatim reports whether s is non-empty printable ASCII without quotes,
// backslashes or HTML-escaped characters.
func verbatim(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if c := s[i]; c < 0x20 || c > 0x7e || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			return false
		}
	}
	return true
}

// ErrLogShrank means the audit file got shorter while SearchNewest read it,
// for example because it was rotated or truncated; retry the search.
var ErrLogShrank = errors.New("audit log shrank during search")

// searchChunk is how much SearchNewest reads from the file at a time.
var searchChunk int64 = 64 << 10

// scanBackwards reads lines from the end of r (of byte length size) in reverse
// order, calling visit for each line until visit returns true, r is exhausted,
// or ctx is cancelled.
func scanBackwards(ctx context.Context, r io.ReaderAt, size int64, visit func(line []byte) (stop bool)) error {
	// buf[:pending] holds the start of the file side's line in progress: the
	// bytes after the last chunk boundary up to the first newline seen so
	// far. One buffer is reused for every chunk.
	var buf []byte
	pending := 0
	stopped := false
	for offset := size; offset > 0 && !stopped; {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := int(min(searchChunk, offset))
		offset -= int64(n)
		need := n + pending
		if cap(buf) < need {
			grown := make([]byte, need, max(need, 2*cap(buf)))
			copy(grown[n:], buf[:pending])
			buf = grown
		} else {
			buf = buf[:need]
			copy(buf[n:], buf[:pending]) // memmove: the ranges may overlap
		}
		if read, err := r.ReadAt(buf[:n], offset); read < n {
			if err == nil || err == io.EOF {
				err = ErrLogShrank
			}
			return err
		}
		first := bytes.IndexByte(buf, '\n')
		if first < 0 {
			if len(buf) > MaxLineBytes {
				return bufio.ErrTooLong
			}
			pending = len(buf)
			continue
		}
		for end := len(buf); end > first && !stopped; {
			start := bytes.LastIndexByte(buf[first+1:end], '\n') + first + 2
			stopped = visit(buf[start:end])
			end = start - 1
		}
		pending = first
	}
	if !stopped {
		visit(buf[:pending])
	}
	return nil
}

// SearchNewest returns the newest events that q matches, at most q.Limit
// (0: all), in file order. It reads the file backwards from its end and
// stops once it has enough, so a query for recent events does not scan the
// whole log. It checks ctx between chunks.
func SearchNewest(ctx context.Context, r io.ReaderAt, size int64, q broker.AuditQuery) ([]Event, error) {
	var found []Event
	full := func() bool { return q.Limit > 0 && len(found) >= q.Limit }
	err := scanBackwards(ctx, r, size, func(line []byte) bool {
		if event, _, ok := parse(q, line); ok {
			found = append(found, event)
		}
		return full()
	})
	if err != nil {
		return nil, err
	}
	slices.Reverse(found)
	return found, nil
}

// SearchPage returns a paginated slice of events matching q (in file order)
// along with the total match count.
func SearchPage(ctx context.Context, r io.ReaderAt, size int64, q broker.AuditQuery) (broker.AuditPage, error) {
	offset := max(q.Offset, 0)
	var found []Event
	total := 0
	err := scanBackwards(ctx, r, size, func(line []byte) bool {
		if event, _, ok := parse(q, line); ok {
			total++
			if total > offset && (q.Limit <= 0 || len(found) < q.Limit) {
				found = append(found, event)
			}
		}
		return false
	})
	if err != nil {
		return broker.AuditPage{}, err
	}
	slices.Reverse(found)
	return broker.AuditPage{
		Events: found,
		Total:  total,
	}, nil
}

// Summarize aggregates audit events in [since, until) from a JSONL file,
// scanning backwards from the end and stopping once events are older than since
// (with a 1-minute grace window for minor out-of-order concurrent appends).
func Summarize(ctx context.Context, r io.ReaderAt, size int64, since, until time.Time, buckets int) (broker.AuditSummary, error) {
	acc := broker.NewAuditSummaryAccumulator(since, until, buckets)
	cutoff := since.Add(-time.Minute)
	err := scanBackwards(ctx, r, size, func(line []byte) bool {
		event, _, ok := parse(broker.AuditQuery{}, line)
		if !ok {
			return false
		}
		if event.Time.Before(cutoff) {
			return true
		}
		acc.Add(event)
		return false
	})
	if err != nil {
		return broker.AuditSummary{}, err
	}
	return acc.Build(), nil
}

// MaxLineBytes bounds one JSONL record (audit event or decision log line).
const MaxLineBytes = 16 << 20

// NewLineScanner reads JSONL records of up to MaxLineBytes.
func NewLineScanner(r io.Reader) *bufio.Scanner {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 1<<20), MaxLineBytes)
	return scanner
}
