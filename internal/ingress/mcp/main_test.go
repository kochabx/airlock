package mcp

import (
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/storage/session"
)

func init() {
	newSessions = func() broker.SessionStore { return &session.Memory{} }
}
