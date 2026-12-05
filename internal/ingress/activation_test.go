package ingress

import (
	"airlock/internal/storage/session"
	"context"
	"testing"

	"airlock/internal/broker"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestActivationIsolationAndRedisSharing(t *testing.T) {
	for _, shared := range []bool{false, true} {
		var store SessionStore = &session.MemorySessions{}
		if shared {
			server := miniredis.RunT(t)
			client := redis.NewClient(&redis.Options{Addr: server.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			store = session.RedisSessions{Client: client}
		}
		// Two servers (replicas) over the same store.
		a, b := &Server{Sessions: store}, &Server{Sessions: store}
		p := broker.Principal{Subject: "alice", Tenant: "a", SessionID: "session"}
		a.activate(context.Background(), p, []string{"pods.logs"})
		if !b.activated(context.Background(), p)["pods.logs"] {
			t.Fatal("activation unavailable")
		}
		other := p
		other.Tenant = "b"
		if len(b.activated(context.Background(), other)) != 0 {
			t.Fatal("activation crossed tenant")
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
