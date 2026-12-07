package ingress

import (
	"context"
	"crypto/sha256"
	"fmt"

	"airlock/internal/broker"
)

func activationKey(p broker.Principal) string {
	return fmt.Sprintf("activation:%x", sha256.Sum256([]byte(p.Tenant+"\x00"+p.Subject+"\x00"+p.SessionID)))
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

// newSessions is the session store a new Server starts with; the
// composition root replaces Server.Sessions with the configured store.
var newSessions = func() broker.SessionStore { return nil }
