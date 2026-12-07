package connector

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"sync"
	"testing"
	"time"
)

func redactToken(line string) string { return strings.ReplaceAll(line, "s3cr3t", "[redacted:token]") }

func TestStderrLinesTruncatedScrubbedAndRinged(t *testing.T) {
	log := NewStderrLog("ops", nil, redactToken)
	frozen := time.Unix(1700000000, 0)
	log.now = func() time.Time { return frozen }
	fmt.Fprint(log, "first token=s3cr3t\nsplit ")
	fmt.Fprint(log, "line\r\n\n")
	fmt.Fprint(log, strings.Repeat("x", 3*StderrMaxLine)+"TAIL\nafter\n")
	got := log.Snapshot()
	if len(got.Lines) != 4 || got.Lines[0].Line != "first token=[redacted:token]" || got.Lines[1].Line != "split line" || got.Lines[3].Line != "after" {
		t.Fatalf("lines: %+v", got.Lines)
	}
	if long := got.Lines[2].Line; len(long) > StderrMaxLine+32 || strings.Contains(long, "TAIL") || got.Truncated != 1 {
		t.Fatalf("long line not cut: %d bytes, truncated=%d", len(long), got.Truncated)
	}
	for i, l := range got.Lines {
		if l.Seq != uint64(i+1) {
			t.Fatalf("line %d seq %d", i, l.Seq)
		}
	}
	// A flood within one instant: only the burst passes, the rest are counted.
	for i := range 1000 {
		fmt.Fprintf(log, "flood %d s3cr3t\n", i)
	}
	got = log.Snapshot()
	if len(got.Lines) != stderrBurst || got.Dropped != uint64(1000+4-stderrBurst) {
		t.Fatalf("rate limit: kept %d dropped %d", len(got.Lines), got.Dropped)
	}
	for _, l := range got.Lines {
		if strings.Contains(l.Line, "s3cr3t") {
			t.Fatalf("unscrubbed line kept: %q", l.Line)
		}
	}
	// Once the limiter refills, the ring keeps only the newest lines.
	for i := range 3 * StderrRingLines {
		frozen = frozen.Add(time.Second)
		fmt.Fprintf(log, "line %d\n", i)
	}
	got = log.Snapshot()
	if len(got.Lines) != StderrRingLines || got.Lines[0].Line != fmt.Sprintf("line %d", 2*StderrRingLines) || got.Lines[StderrRingLines-1].Line != fmt.Sprintf("line %d", 3*StderrRingLines-1) {
		t.Fatalf("ring: %d lines, first %q", len(got.Lines), got.Lines[0].Line)
	}
	// Seq keeps counting kept lines across the wrap, so a poller can resume.
	if first, last := got.Lines[0].Seq, got.Lines[StderrRingLines-1].Seq; last-first != StderrRingLines-1 || last != uint64(stderrBurst+3*StderrRingLines) {
		t.Fatalf("seq across wrap: first %d last %d", first, last)
	}
}

func TestStderrWithoutScrubberWithholds(t *testing.T) {
	log := NewStderrLog("ops", nil, nil)
	fmt.Fprint(log, "password=hunter2\n")
	if got := log.Snapshot().Lines; len(got) != 1 || got[0].Line != withheldLine {
		t.Fatalf("raw line kept without scrubber: %+v", got)
	}
}

// TestStdioStderrCaptured starts a child that is not an MCP server: it
// floods stderr with credentials and exits. The capture must hold only
// scrubbed, bounded lines and leave no goroutine behind.
func TestStdioStderrCaptured(t *testing.T) {
	script := filepath.Join(t.TempDir(), "crash.sh")
	body := "#!/bin/sh\necho 'npx: fetching token=s3cr3t' >&2\ni=0\nwhile [ $i -lt 2000 ]; do echo \"spam $i s3cr3t\" >&2; i=$((i+1)); done\nexit 3\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	var logged lockedBuffer
	source := NewMCP(Upstream{Transport: "stdio", Command: script})
	source.Name, source.Scrub = "crashy", redactToken
	source.Logger = newTextLogger(&logged)
	if err := source.Start(t.Context()); err == nil {
		t.Fatal("non-MCP child started")
	}
	_ = source.Stop()
	tail, ok := source.Stderr()
	if !ok || len(tail.Lines) == 0 || len(tail.Lines) > StderrRingLines || tail.Dropped == 0 {
		t.Fatalf("capture: ok=%v lines=%d dropped=%d", ok, len(tail.Lines), tail.Dropped)
	}
	if tail.Lines[0].Line != "npx: fetching token=[redacted:token]" {
		t.Fatalf("first line: %q", tail.Lines[0].Line)
	}
	if strings.Contains(logged.String(), "s3cr3t") || !strings.Contains(logged.String(), "upstream=crashy") {
		t.Fatalf("log not scrubbed or untagged: %.300s", logged.String())
	}
	if _, ok := NewMCP(Upstream{Transport: "http"}).Stderr(); ok {
		t.Fatal("http upstream reports stderr")
	}
	var profile bytes.Buffer
	if err := pprof.Lookup("goroutineleak").WriteTo(&profile, 1); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(profile.String(), "total 0") {
		t.Fatalf("goroutine leaks: %s", profile.String())
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newTextLogger(w *lockedBuffer) *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }
