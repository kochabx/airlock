package mcp

import (
	"context"

	"github.com/kochabx/airlock/internal/storage/memstore"
	"github.com/kochabx/airlock/internal/storage/redisstore"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/redis/go-redis/v9"
)

func TestActivationIsolationAndRedisSharing(t *testing.T) {
	for _, shared := range []bool{false, true} {
		var store broker.SessionStore = &memstore.Sessions{}
		if shared {
			server := miniredis.RunT(t)
			client := redis.NewClient(&redis.Options{Addr: server.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			store = redisstore.Sessions{Client: client}
		}
		// Two servers (replicas) over the same store.
		a, b := &Server{Sessions: store}, &Server{Sessions: store}
		p := broker.Principal{Subject: "alice", SessionID: "session"}
		a.activate(context.Background(), p, []string{"pods.logs"})
		if !b.activated(context.Background(), p)["pods.logs"] {
			t.Fatal("activation unavailable")
		}
		other := p
		other.Subject = "bob"
		if len(b.activated(context.Background(), other)) != 0 {
			t.Fatal("activation crossed subject")
		}
		other = p
		other.SessionID = "other"
		if len(b.activated(context.Background(), other)) != 0 {
			t.Fatal("activation crossed session")
		}
		other = p
		other.EphemeralSession = true
		if len(b.activated(context.Background(), other)) != 0 {
			t.Fatal("ephemeral activation retained")
		}
	}
}
