package ingress

import (
	"context"
	"crypto/sha256"
	"fmt"

	"airlock/internal/broker"
)

// SessionStore keeps per-session state that replicas share: the tools a
// session activated through tool search, and temporary query artifacts.
type SessionStore interface {
	// Activated returns the tool names activated under key.
	Activated(ctx context.Context, key string) (map[string]bool, error)
	// Activate adds names under key (at most maxActivated per key).
	Activate(ctx context.Context, key string, names []string) error
	// SaveArtifact keeps raw under id for its TTL, at most
	// maxOwnerArtifacts per owner.
	SaveArtifact(ctx context.Context, id, owner string, raw []byte) error
	// LoadArtifact returns a saved artifact; errArtifactGone when missing.
	LoadArtifact(ctx context.Context, id string) ([]byte, error)
}

func activationKey(p broker.Principal) string {
	return fmt.Sprintf("airlock:activation:%x", sha256.Sum256([]byte(p.Tenant+"\x00"+p.Subject+"\x00"+p.SessionID)))
}

func (s *Server) activated(ctx context.Context, p broker.Principal) map[string]bool {
	if p.EphemeralSession || p.SessionID == "" {
		return nil
	}
	names, err := s.Sessions.Activated(ctx, activationKey(p))
	if err != nil {
		return nil
	}
	return names
}

func (s *Server) activate(ctx context.Context, p broker.Principal, names []string) {
	if p.EphemeralSession || p.SessionID == "" || len(names) == 0 {
		return
	}
	_ = s.Sessions.Activate(ctx, activationKey(p), names)
}
