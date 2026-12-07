package ingress

import (
	"airlock/internal/broker"
	"airlock/internal/storage/session"
)

func init() {
	newSessions = func() broker.SessionStore { return &session.Memory{} }
}
