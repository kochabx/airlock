package storage

import (
	"bytes"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestRedisSaltsSharedAcrossReplicas(t *testing.T) {
	server := miniredis.RunT(t)
	a := RedisSalts{Client: redis.NewClient(&redis.Options{Addr: server.Addr()}), Prefix: "airlock:"}
	b := RedisSalts{Client: redis.NewClient(&redis.Options{Addr: server.Addr()}), Prefix: "airlock:"}
	defer a.Client.Close()
	defer b.Client.Close()
	s1, err := a.Salt(t.Context(), "session-1")
	if err != nil {
		t.Fatal(err)
	}
	s2, _ := b.Salt(t.Context(), "session-1")
	if !bytes.Equal(s1, s2) {
		t.Fatal("replicas produced different pseudonym salts for one session")
	}
	_ = a.Forget(t.Context(), "session-1")
	if s3, _ := b.Salt(t.Context(), "session-1"); bytes.Equal(s1, s3) {
		t.Fatal("salt survived Forget")
	}
}
