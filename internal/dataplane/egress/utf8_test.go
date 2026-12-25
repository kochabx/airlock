package egress

import (
	"github.com/kochabx/airlock/internal/dataplane/dlp"
	"strings"
	"testing"
	"unicode/utf8"
)

// testStream is a standard-level stream scrubber with string-only results.
type testStreamScrubber struct{ *streamScrubber }

func testStream() testStreamScrubber {
	s := &scrubber{engine: dlp.DefaultEngine()}
	return testStreamScrubber{&streamScrubber{scrubber: s, stream: s.engine.NewStream(s.opts)}}
}

func (s testStreamScrubber) write(chunk string) string {
	out, _, _, _ := s.Write(chunk)
	return out
}

func (s testStreamScrubber) flush() string {
	out, _, _, _ := s.Flush()
	return out
}

// A stream of CJK text separated only by ideographic spaces (U+3000, three
// bytes) is cut after the whole space: every emitted piece is valid UTF-8.
func TestStreamCutKeepsMultiByteWhitespace(t *testing.T) {
	s := testStream()
	word := strings.Repeat("密", 20) + "　\n"
	var pieces []string
	for range 200 {
		if out := s.write(word); out != "" {
			pieces = append(pieces, out)
		}
	}
	pieces = append(pieces, s.flush())
	if len(pieces) < 2 {
		t.Fatal("stream never cut")
	}
	for i, p := range pieces {
		if !utf8.ValidString(p) {
			t.Fatalf("piece %d is not valid UTF-8: %q", i, p[len(p)-6:])
		}
	}
	if got := strings.Join(pieces, ""); got != strings.Repeat(word, 200) {
		t.Fatal("stream lost or changed text")
	}
	if !utf8.ValidString(s.injTail) {
		t.Fatalf("injection tail split a rune: %q", s.injTail)
	}
}

func TestHeadTailKeepsMultiByteWhitespace(t *testing.T) {
	text := strings.Repeat("中", 400) + "　\n" + strings.Repeat("文", 4000) + "　\n" + strings.Repeat("字", 400)
	out, cut := headTail(text, 4096)
	if !cut || !utf8.ValidString(out) {
		t.Fatalf("headTail = cut %v valid %v", cut, utf8.ValidString(out))
	}
}

func TestInjectionTailOnRuneBoundary(t *testing.T) {
	s := testStream()
	// Odd-length ASCII prefix shifts every later rune off a 256 boundary.
	s.emit("x"+strings.Repeat("密", 400), dlp.Report{})
	if !utf8.ValidString(s.injTail) || len(s.injTail) > streamOverlap {
		t.Fatalf("injTail = %d bytes, valid %v", len(s.injTail), utf8.ValidString(s.injTail))
	}
}
