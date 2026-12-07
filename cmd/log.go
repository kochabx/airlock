package cmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Log formats for --log-format / AIRLOCK_LOG_FORMAT. auto picks colored
// text on an interactive terminal (unless NO_COLOR is set) and JSON
// everywhere else (containers, pipes, files).
const (
	LogAuto = "auto"
	LogText = "text"
	LogJSON = "json"
)

// logSettings decides the handler; the hooks keep it testable.
type logSettings struct {
	Format   string
	Getenv   func(string) string
	Terminal func(io.Writer) bool
}

// isTerminal reports whether w is an interactive character device.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func (s logSettings) handler(w io.Writer) (slog.Handler, error) {
	getenv, terminal := s.Getenv, s.Terminal
	if getenv == nil {
		getenv = os.Getenv
	}
	if terminal == nil {
		terminal = isTerminal
	}
	format := strings.ToLower(strings.TrimSpace(s.Format))
	if format == "" {
		format = strings.ToLower(strings.TrimSpace(getenv("AIRLOCK_LOG_FORMAT")))
	}
	tty := terminal(w)
	color := tty && getenv("NO_COLOR") == ""
	switch format {
	case "", LogAuto:
		if tty {
			return newTextHandler(w, color, nil), nil
		}
		return slog.NewJSONHandler(w, nil), nil
	case LogText:
		return newTextHandler(w, color, nil), nil
	case LogJSON:
		return slog.NewJSONHandler(w, nil), nil
	}
	return nil, fmt.Errorf("log format %q: use auto, text or json", format)
}

// NewLogger is the process logger before flags are parsed: auto, or
// AIRLOCK_LOG_FORMAT when it is valid. It only ever writes to stderr;
// stdout carries the stdio MCP protocol.
func NewLogger() *slog.Logger {
	h, err := logSettings{}.handler(os.Stderr)
	if err != nil {
		h, _ = logSettings{Format: LogAuto}.handler(os.Stderr)
	}
	return slog.New(h)
}

// configureLogger switches logger, in place, to the requested format so
// every command holding the pointer follows --log-format.
func configureLogger(logger *slog.Logger, format string) error {
	h, err := logSettings{Format: format}.handler(os.Stderr)
	if err != nil {
		return err
	}
	*logger = *slog.New(h)
	return nil
}

// logTimeLayout is the text timestamp: full local date and time.
const logTimeLayout = "2006-01-02 15:04:05.000"

const (
	ansiReset  = "\x1b[0m"
	ansiFaint  = "\x1b[2m"
	ansiRed    = "\x1b[91m"
	ansiGreen  = "\x1b[92m"
	ansiYellow = "\x1b[93m"
	ansiBlue   = "\x1b[94m"
)

// textHandler is a tint-style human handler: faint time and keys, a
// colored three-letter level, and red error values.
type textHandler struct {
	mu     *sync.Mutex
	w      io.Writer
	color  bool
	level  slog.Leveler
	attrs  []byte // pre-rendered WithAttrs output
	groups []string
}

func newTextHandler(w io.Writer, color bool, level slog.Leveler) *textHandler {
	if level == nil {
		level = slog.LevelInfo
	}
	return &textHandler{mu: &sync.Mutex{}, w: w, color: color, level: level}
}

func (h *textHandler) Enabled(_ context.Context, l slog.Level) bool {
	return l >= h.level.Level()
}

func (h *textHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	c := *h
	buf := bytes.NewBuffer(slices.Clone(h.attrs))
	prefix := groupPrefix(h.groups)
	for _, a := range attrs {
		c.appendAttr(buf, prefix, a)
	}
	c.attrs = buf.Bytes()
	return &c
}

func (h *textHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := *h
	c.groups = append(slices.Clip(h.groups), name)
	return &c
}

func groupPrefix(groups []string) string {
	if len(groups) == 0 {
		return ""
	}
	return strings.Join(groups, ".") + "."
}

func (h *textHandler) paint(buf *bytes.Buffer, code, text string) {
	if h.color {
		buf.WriteString(code)
		buf.WriteString(text)
		buf.WriteString(ansiReset)
		return
	}
	buf.WriteString(text)
}

func (h *textHandler) Handle(_ context.Context, r slog.Record) error {
	buf := &bytes.Buffer{}
	if !r.Time.IsZero() {
		h.paint(buf, ansiFaint, r.Time.Format(logTimeLayout))
		buf.WriteByte(' ')
	}
	h.writeLevel(buf, r.Level)
	buf.WriteByte(' ')
	buf.WriteString(r.Message)
	buf.Write(h.attrs)
	prefix := groupPrefix(h.groups)
	r.Attrs(func(a slog.Attr) bool {
		h.appendAttr(buf, prefix, a)
		return true
	})
	buf.WriteByte('\n')
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := h.w.Write(buf.Bytes())
	return err
}

func (h *textHandler) writeLevel(buf *bytes.Buffer, l slog.Level) {
	name, code, base := "ERR", ansiRed, slog.LevelError
	switch {
	case l < slog.LevelInfo:
		name, code, base = "DBG", ansiBlue, slog.LevelDebug
	case l < slog.LevelWarn:
		name, code, base = "INF", ansiGreen, slog.LevelInfo
	case l < slog.LevelError:
		name, code, base = "WRN", ansiYellow, slog.LevelWarn
	}
	if delta := l - base; delta != 0 {
		name += fmt.Sprintf("%+d", delta)
	}
	h.paint(buf, code, name)
}

func (h *textHandler) appendAttr(buf *bytes.Buffer, prefix string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	if a.Value.Kind() == slog.KindGroup {
		group := a.Value.Group()
		if len(group) == 0 {
			return
		}
		if a.Key != "" {
			prefix += a.Key + "."
		}
		for _, g := range group {
			h.appendAttr(buf, prefix, g)
		}
		return
	}
	buf.WriteByte(' ')
	h.paint(buf, ansiFaint, prefix+a.Key+"=")
	value := formatValue(a.Value)
	if a.Key == "error" || a.Key == "err" {
		h.paint(buf, ansiRed, value)
		return
	}
	buf.WriteString(value)
}

func formatValue(v slog.Value) string {
	switch v.Kind() {
	case slog.KindString:
		return quoteIfNeeded(v.String())
	case slog.KindTime:
		return v.Time().Format(time.RFC3339Nano)
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindAny:
		if err, ok := v.Any().(error); ok {
			return quoteIfNeeded(err.Error())
		}
		return quoteIfNeeded(fmt.Sprint(v.Any()))
	default:
		return v.String()
	}
}

// quoteIfNeeded keeps simple values bare and quotes anything with spaces,
// quotes, '=' or control characters (including ANSI escapes).
func quoteIfNeeded(s string) string {
	if s == "" {
		return `""`
	}
	for _, r := range s {
		if unicode.IsSpace(r) || r == '"' || r == '=' || !unicode.IsPrint(r) {
			return strconv.Quote(s)
		}
	}
	return s
}
