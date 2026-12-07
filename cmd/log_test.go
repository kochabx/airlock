package cmd

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type env map[string]string

func (e env) get(k string) string { return e[k] }

func tty(bool) func(io.Writer) bool { return func(io.Writer) bool { return true } }

var notTTY = func(io.Writer) bool { return false }

func logWith(t *testing.T, s logSettings, log func(*slog.Logger)) string {
	t.Helper()
	var buf bytes.Buffer
	h, err := s.handler(&buf)
	if err != nil {
		t.Fatal(err)
	}
	log(slog.New(h))
	return buf.String()
}

func TestLogFormatSelection(t *testing.T) {
	hello := func(l *slog.Logger) { l.Info("hello", "k", "v") }
	isJSON := func(out string) bool { var m map[string]any; return json.Unmarshal([]byte(out), &m) == nil }
	for name, c := range map[string]struct {
		s           logSettings
		json, color bool
	}{
		"tty auto is colored text":   {logSettings{Getenv: env{}.get, Terminal: tty(true)}, false, true},
		"NO_COLOR disables ANSI":     {logSettings{Getenv: env{"NO_COLOR": "1"}.get, Terminal: tty(true)}, false, false},
		"pipe auto is JSON":          {logSettings{Getenv: env{}.get, Terminal: notTTY}, true, false},
		"flag forces json on a tty":  {logSettings{Format: "json", Getenv: env{}.get, Terminal: tty(true)}, true, false},
		"flag forces text on a pipe": {logSettings{Format: "text", Getenv: env{}.get, Terminal: notTTY}, false, false},
		"env forces json":            {logSettings{Getenv: env{"AIRLOCK_LOG_FORMAT": "json"}.get, Terminal: tty(true)}, true, false},
		"flag beats env":             {logSettings{Format: "text", Getenv: env{"AIRLOCK_LOG_FORMAT": "json"}.get, Terminal: tty(true)}, false, true},
		"explicit auto":              {logSettings{Format: "AUTO", Getenv: env{}.get, Terminal: notTTY}, true, false},
	} {
		out := logWith(t, c.s, hello)
		if isJSON(out) != c.json {
			t.Errorf("%s: json=%v: %q", name, !c.json, out)
		}
		if strings.Contains(out, "\x1b[") != c.color {
			t.Errorf("%s: color=%v: %q", name, !c.color, out)
		}
		if !c.json && (!strings.Contains(out, "INF") || !strings.Contains(out, " hello ")) {
			t.Errorf("%s: text layout: %q", name, out)
		}
	}
	if _, err := (logSettings{Format: "xml", Getenv: env{}.get}).handler(io.Discard); err == nil {
		t.Error("unknown format accepted")
	}
	if _, err := (logSettings{Getenv: env{"AIRLOCK_LOG_FORMAT": "yaml"}.get}).handler(io.Discard); err == nil {
		t.Error("unknown env format accepted")
	}
}

func TestTextHandlerLayout(t *testing.T) {
	plain := logSettings{Format: "text", Getenv: env{}.get, Terminal: notTTY}
	out := logWith(t, plain, func(l *slog.Logger) {
		l = l.With("upstream", "k8s").WithGroup("req").With("id", 7)
		l.Warn("slow call", "took", 1500*time.Millisecond, slog.Group("user", "name", "bob smith"), "error", errors.New("boom: x=1"))
		l.Debug("hidden")
		l.Log(t.Context(), slog.LevelError+2, "worse", "token", secretValue{})
	})
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines: %q", out)
	}
	want := `WRN slow call upstream=k8s req.id=7 req.took=1.5s req.user.name="bob smith" req.error="boom: x=1"`
	if !strings.HasSuffix(lines[0], want) {
		t.Errorf("got  %q\nwant suffix %q", lines[0], want)
	}
	if f := strings.Fields(lines[0]); len(f) < 2 {
		t.Fatalf("layout: %q", lines[0])
	} else if _, err := time.Parse(logTimeLayout, f[0]+" "+f[1]); err != nil {
		t.Errorf("timestamp: %q", lines[0])
	}
	if !strings.Contains(lines[1], "ERR+2 worse") || !strings.Contains(lines[1], "req.token=[redacted:secret]") {
		t.Errorf("LogValuer / level offset: %q", lines[1])
	}
	// Values that would forge fields or terminal escapes are quoted.
	out = logWith(t, plain, func(l *slog.Logger) { l.Info("m", "v", "a\x1b[31m b", "e", "") })
	if !strings.Contains(out, `v="a\x1b[31m b" e=""`) {
		t.Errorf("quoting: %q", out)
	}

	color := logSettings{Format: "text", Getenv: env{}.get, Terminal: tty(true)}
	out = logWith(t, color, func(l *slog.Logger) {
		l.Info("ok", "k", "v")
		l.Error("failed", "err", "bad", "error", errors.New("worse"))
		l.Warn("w")
		l.Debug("not shown")
	})
	for _, want := range []string{
		ansiFaint, ansiGreen + "INF" + ansiReset, ansiRed + "ERR" + ansiReset, ansiYellow + "WRN" + ansiReset,
		ansiFaint + "k=" + ansiReset + "v", ansiFaint + "err=" + ansiReset + ansiRed + "bad" + ansiReset,
		ansiFaint + "error=" + ansiReset + ansiRed + "worse" + ansiReset,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	h := newTextHandler(io.Discard, false, slog.LevelDebug)
	if !h.Enabled(t.Context(), slog.LevelDebug) || h.WithGroup("") != slog.Handler(h) || h.WithAttrs(nil) != slog.Handler(h) {
		t.Error("handler identities")
	}
	var dbg bytes.Buffer
	slog.New(newTextHandler(&dbg, true, slog.LevelDebug)).Debug("d")
	if !strings.Contains(dbg.String(), ansiBlue+"DBG"+ansiReset) {
		t.Errorf("debug color: %q", dbg.String())
	}
}

type secretValue struct{}

func (secretValue) LogValue() slog.Value { return slog.StringValue("[redacted:secret]") }

// lineCounter fails if two writes interleave.
type lineCounter struct {
	mu     sync.Mutex
	busy   bool
	lines  int
	broken bool
}

func (c *lineCounter) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.busy {
		c.broken = true
	}
	c.busy = true
	c.mu.Unlock()
	time.Sleep(time.Microsecond)
	c.mu.Lock()
	c.busy = false
	c.lines += bytes.Count(p, []byte("\n"))
	c.mu.Unlock()
	return len(p), nil
}

func TestTextHandlerConcurrentWrites(t *testing.T) {
	w := &lineCounter{}
	base := slog.New(newTextHandler(w, true, nil))
	var wg sync.WaitGroup
	for i := range 16 {
		l := base.With("worker", i).WithGroup("g")
		wg.Go(func() {
			for j := range 50 {
				l.Info("tick", "j", j)
			}
		})
	}
	wg.Wait()
	if w.broken || w.lines != 16*50 {
		t.Fatalf("interleaved=%v lines=%d", w.broken, w.lines)
	}
}

func TestLoggerWritesOnlyToStderr(t *testing.T) {
	stdoutR, stdoutW, _ := os.Pipe()
	stderrR, stderrW, _ := os.Pipe()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = stdoutW, stderrW
	t.Setenv("AIRLOCK_LOG_FORMAT", "")
	logger := NewLogger()
	logger.Info("auto")
	for _, format := range []string{"text", "json", "auto", ""} {
		if err := configureLogger(logger, format); err != nil {
			t.Fatal(err)
		}
		logger.Info("line", "format", format)
	}
	err := configureLogger(logger, "xml")
	os.Stdout, os.Stderr = oldOut, oldErr
	stdoutW.Close()
	stderrW.Close()
	out, _ := io.ReadAll(stdoutR)
	errOut, _ := io.ReadAll(stderrR)
	if err == nil {
		t.Error("bad --log-format accepted")
	}
	if len(out) != 0 {
		t.Fatalf("logs on stdout: %q", out)
	}
	if n := strings.Count(string(errOut), "\n"); n != 5 || !strings.Contains(string(errOut), "INF line format=text") || !strings.Contains(string(errOut), `"format":"json"`) {
		t.Fatalf("stderr (%d lines): %q", n, errOut)
	}
}

func TestLogFormatFlag(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	root := NewRoot(logger)
	root.SetArgs([]string{"--log-format", "xml", "check"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "log format") {
		t.Fatalf("bad flag: %v", err)
	}
	if f := root.PersistentFlags().Lookup("log-format"); f == nil {
		t.Fatal("no --log-format flag")
	}
}
