package mcp

import (
	"errors"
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
