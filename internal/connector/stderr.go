package connector

import (
	"bytes"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// stderr capture of local stdio upstreams: every line is truncated, rate
// limited and scrubbed before it reaches the log or the ring buffer that
// `airlock status` shows. Scrub is injected by the composition root (egress
// DLP), so this package never depends on egress.

const (
	// StderrMaxLine bounds one captured line; longer lines are cut.
	StderrMaxLine = 4 << 10
	// StderrRingLines is how many scrubbed lines each upstream keeps.
	StderrRingLines = 100
	// stderrRate and stderrBurst bound how many lines per second are
	// scrubbed, logged and kept; the rest are counted as dropped.
	stderrRate  = 20
	stderrBurst = 50
)

// withheldLine replaces every line when no scrubber was injected, so raw
// child output can never leak into logs.
const withheldLine = "[stderr line withheld: no scrubber configured]"

// StderrLine is one scrubbed stderr line.
type StderrLine struct {
	// Seq numbers kept lines from 1 per upstream, so a live view can append
	// only what is new since its last poll.
	Seq  uint64    `json:"seq"`
	Time time.Time `json:"time"`
	Line string    `json:"line"`
}

// StderrLog is an io.Writer for a child's stderr. It is safe for concurrent
// use; Write never blocks on logging beyond the scrubber itself.
type StderrLog struct {
	Upstream string
	Logger   *slog.Logger
	Scrub    func(string) string

	mu        sync.Mutex
	partial   []byte
	skipping  bool // the current line was already cut at StderrMaxLine
	limiter   *rate.Limiter
	ring      [StderrRingLines]StderrLine
	next, n   int
	seq       uint64
	dropped   uint64
	truncated uint64
	now       func() time.Time
}

// NewStderrLog builds a capture for one upstream.
func NewStderrLog(upstream string, logger *slog.Logger, scrub func(string) string) *StderrLog {
	return &StderrLog{
		Upstream: upstream,
		Logger:   logger,
		Scrub:    scrub,
		limiter:  rate.NewLimiter(stderrRate, stderrBurst),
		now:      time.Now,
	}
}

func (l *StderrLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	written := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		chunk := p
		if i >= 0 {
			chunk = p[:i]
		}
		if !l.skipping {
			room := StderrMaxLine - len(l.partial)
			if len(chunk) > room {
				l.partial = append(l.partial, chunk[:room]...)
				l.truncated++
				l.emit(string(l.partial) + " …[truncated]")
				l.partial, l.skipping = l.partial[:0], true
			} else {
				l.partial = append(l.partial, chunk...)
			}
		}
		if i < 0 {
			break
		}
		if !l.skipping {
			l.emit(string(l.partial))
		}
		l.partial, l.skipping = l.partial[:0], false
		p = p[i+1:]
	}
	return written, nil
}

// Flush emits a final line that had no trailing newline.
func (l *StderrLog) Flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.partial) > 0 && !l.skipping {
		l.emit(string(l.partial))
	}
	l.partial, l.skipping = l.partial[:0], false
}

// emit runs with mu held.
func (l *StderrLog) emit(line string) {
	line = string(bytes.TrimRight([]byte(line), "\r"))
	if line == "" {
		return
	}
	if !l.limiter.AllowN(l.now(), 1) {
		l.dropped++
		return
	}
	if l.Scrub != nil {
		line = l.Scrub(line)
	} else {
		line = withheldLine
	}
	l.seq++
	l.ring[l.next] = StderrLine{Seq: l.seq, Time: l.now().UTC(), Line: line}
	l.next = (l.next + 1) % StderrRingLines
	l.n = min(l.n+1, StderrRingLines)
	if l.Logger != nil {
		l.Logger.Warn("upstream stderr", "upstream", l.Upstream, "line", line)
	}
}

// StderrSnapshot is what status reports for one upstream.
type StderrSnapshot struct {
	Lines     []StderrLine `json:"lines"`
	Dropped   uint64       `json:"dropped,omitempty"`
	Truncated uint64       `json:"truncated,omitempty"`
}

// Snapshot returns the kept lines, oldest first.
func (l *StderrLog) Snapshot() StderrSnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := StderrSnapshot{Lines: make([]StderrLine, 0, l.n), Dropped: l.dropped, Truncated: l.truncated}
	start := (l.next - l.n + StderrRingLines) % StderrRingLines
	for i := range l.n {
		out.Lines = append(out.Lines, l.ring[(start+i)%StderrRingLines])
	}
	return out
}
