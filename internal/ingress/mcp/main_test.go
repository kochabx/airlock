package mcp

import (
	"github.com/kochabx/airlock/internal/broker"

	"github.com/kochabx/airlock/internal/storage/memstore"
)

func init() {
	newSessions = func() broker.SessionStore { return &memstore.Sessions{} }
}
