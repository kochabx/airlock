package protocol

import (
	"errors"
	"strings"
	"testing"
)

func TestReadSSEMultilineAndEvents(t *testing.T) {
	raw := "event: message\ndata: line1\ndata: line2\n\n" +
		": comment ignored\n" +
		"data: [DONE]\n\n"
	type item struct{ ev, data string }
	var got []item
	err := ReadSSE(strings.NewReader(raw), 64*1024, 1024, func(ev, data string) bool {
		got = append(got, item{ev, data})
		return true
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d events, want 2: %+v", len(got), got)
	}
	if got[0].ev != "message" || got[0].data != "line1\nline2" {
		t.Fatalf("event 0 mismatch: %+v", got[0])
	}
	if got[1].ev != "" || got[1].data != "[DONE]" {
		t.Fatalf("event 1 mismatch: %+v", got[1])
	}
}

func TestReadSSEMaxEventBytes(t *testing.T) {
	raw := "data: 123456\ndata: 7890\n\n"
	err := ReadSSE(strings.NewReader(raw), 64*1024, 8, func(_, _ string) bool { return true })
	if !errors.Is(err, ErrSSEEventTooLarge) {
		t.Fatalf("got %v, want ErrSSEEventTooLarge", err)
	}
}
