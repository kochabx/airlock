package ingress

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/kochabx/airlock/internal/broker"
)

func activationKey(p broker.Principal) string {
	return fmt.Sprintf("activation:%x", sha256.Sum256([]byte(p.Tenant+"\x00"+p.Subject+"\x00"+p.SessionID)))
}

func (s *Server) activated(ctx context.Context, p broker.Principal) map[string]bool {
	if p.EphemeralSession || p.SessionID == "" {
		return nil
	}
	names, err := s.sessions().Activated(ctx, activationKey(p))
	if err != nil {
		return nil
	}
	return names
}

func (s *Server) activate(ctx context.Context, p broker.Principal, names []string) {
	if p.EphemeralSession || p.SessionID == "" || len(names) == 0 {
		return
	}
	_ = s.sessions().Activate(ctx, activationKey(p), names)
}

// newSessions is the session store a new Server starts with; the
// composition root replaces Server.Sessions with the configured store.
var newSessions = func() broker.SessionStore { return noSessions{} }

// errNoSessions reports a Server used without a session store.
var errNoSessions = errors.New("ingress: no session store configured")

// noSessions stands in until a store is set: nothing is activated and
// artifacts are neither kept nor found, so a missing store fails closed
// instead of panicking.
type noSessions struct{}

func (noSessions) RegisterMCP(context.Context, string, string) error { return errNoSessions }
func (noSessions) TouchMCP(context.Context, string, string) (bool, error) {
	return false, errNoSessions
}
func (noSessions) DeleteMCP(context.Context, string, string) (bool, error) {
	return false, errNoSessions
}

func (noSessions) Activated(context.Context, string) (map[string]bool, error) {
	return nil, errNoSessions
}
func (noSessions) Activate(context.Context, string, []string) error { return errNoSessions }
func (noSessions) SaveArtifact(context.Context, string, string, []byte) error {
	return errNoSessions
}
func (noSessions) LoadArtifact(context.Context, string, string) ([]byte, error) {
	return nil, broker.ErrArtifactGone
}
