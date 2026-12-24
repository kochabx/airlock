package runner

import (
	"bytes"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"golang.org/x/time/rate"
)

const (
	stderrRingLines = 100
	stderrMaxLine   = 4096
	stderrRate      = 20
	stderrBurst     = 50
)

// StderrRing is a bounded, rate-limited ring buffer of raw container/process
// stderr lines with monotonic sequence numbers.
type StderrRing struct {
	mu        sync.Mutex
	lines     [stderrRingLines]controlplane.RunnerLogLine
	head      int
	count     int
	seq       uint64
	dropped   uint64
	truncated uint64
	limiter   *rate.Limiter
	buf       []byte
	overflow  bool
	now       func() time.Time
}

// NewStderrRing creates a new bounded stderr ring buffer.
func NewStderrRing() *StderrRing {
	return &StderrRing{
		limiter: rate.NewLimiter(rate.Limit(stderrRate), stderrBurst),
		now:     func() time.Time { return time.Now().UTC() },
	}
}

// Write implements io.Writer, splitting lines, truncating >4KB lines, and
// applying token-bucket rate limiting.
func (r *StderrRing) Write(p []byte) (int, error) {
	n := len(p)
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(p) > 0 {
		part, rest, complete := bytes.Cut(p, []byte{'\n'})
		keep := min(len(part), stderrMaxLine+1-len(r.buf))
		r.buf = append(r.buf, part[:keep]...)
		r.overflow = r.overflow || keep < len(part)
		if complete {
			r.flushLocked()
		}
		p = rest
	}
	return n, nil
}

// Flush flushes any trailing partial line.
func (r *StderrRing) Flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.flushLocked()
}

func (r *StderrRing) flushLocked() {
	line := r.buf
	if !r.overflow {
		line = bytes.TrimSuffix(line, []byte{'\r'})
	}
	if len(line) > 0 {
		r.pushLineLocked(line[:min(len(line), stderrMaxLine)], r.overflow || len(line) > stderrMaxLine)
	}
	r.buf = r.buf[:0]
	r.overflow = false
}

func (r *StderrRing) pushLineLocked(line []byte, trunc bool) {
	if trunc {
		r.truncated++
	}
	now := r.now()
	if !r.limiter.AllowN(now, 1) {
		r.dropped++
		return
	}
	r.seq++
	entry := controlplane.RunnerLogLine{
		Seq:  r.seq,
		Time: now,
		Line: string(line),
	}
	if r.count < stderrRingLines {
		r.lines[(r.head+r.count)%stderrRingLines] = entry
		r.count++
	} else {
		r.lines[r.head] = entry
		r.head = (r.head + 1) % stderrRingLines
	}
}

// Snapshot returns all buffered lines with Seq > sinceSeq.
func (r *StderrRing) Snapshot(sinceSeq uint64) controlplane.RunnerLogs {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]controlplane.RunnerLogLine, 0, r.count)
	for i := range r.count {
		entry := r.lines[(r.head+i)%stderrRingLines]
		if entry.Seq > sinceSeq {
			out = append(out, entry)
		}
	}
	return controlplane.RunnerLogs{
		Lines:     out,
		Dropped:   r.dropped,
		Truncated: r.truncated,
	}
}

// Push records a pre-split log line with its original timestamp, applying the
// same line-length truncation and rate limiting as Write.
func (r *StderrRing) Push(at time.Time, line string) {
	if line == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	raw := []byte(line)
	trunc := len(raw) > stderrMaxLine
	if trunc {
		raw = raw[:stderrMaxLine]
		r.truncated++
	}
	if at.IsZero() {
		at = r.now()
	}
	if !r.limiter.AllowN(at, 1) {
		r.dropped++
		return
	}
	r.seq++
	entry := controlplane.RunnerLogLine{
		Seq:  r.seq,
		Time: at,
		Line: string(raw),
	}
	if r.count < stderrRingLines {
		r.lines[(r.head+r.count)%stderrRingLines] = entry
		r.count++
	} else {
		r.lines[r.head] = entry
		r.head = (r.head + 1) % stderrRingLines
	}
}
