package ingress

import (
	"errors"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

func TestServerWithoutSessionsFailsClosed(t *testing.T) {
	s := &Server{}
	if _, err := s.sessions().LoadArtifact(t.Context(), "id", "owner"); !errors.Is(err, broker.ErrArtifactGone) {
		t.Fatalf("LoadArtifact err = %v", err)
	}
	p := broker.Principal{Subject: "a", SessionID: "s"}
	s.activate(t.Context(), p, []string{"x"})
	if got := s.activated(t.Context(), p); got != nil {
		t.Fatalf("activated = %v", got)
	}
}

func TestPasswordBytes(t *testing.T) {
	for _, tc := range []struct {
		pw string
		ok bool
	}{
		{"short", false},
		{strings.Repeat("a", 10), true},
		{strings.Repeat("a", 72), true},
		{strings.Repeat("a", 73), false},
		// 30 runes, 90 bytes: passes a rune count of 72, not bcrypt's limit.
		{strings.Repeat("密", 30), false},
	} {
		if got := passwordBytesOK(tc.pw); got != tc.ok {
			t.Errorf("passwordBytesOK(%d bytes) = %v", len(tc.pw), got)
		}
	}
}
