package connector

import (
	"context"
	"github.com/kochabx/airlock/internal/storage/redisstore"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/redis/go-redis/v9"
)

func TestRedisQuotasSharedAcrossReplicas(t *testing.T) {
	server := miniredis.RunT(t)
	fixed := func() time.Time { return time.Unix(1700000000, 0) }
	a := redisstore.Limiter{Client: redis.NewClient(&redis.Options{Addr: server.Addr()}), Prefix: "airlock:", Now: fixed}
	b := redisstore.Limiter{Client: redis.NewClient(&redis.Options{Addr: server.Addr()}), Prefix: "airlock:", Now: fixed}
	defer a.Client.Close()
	defer b.Client.Close()
	allowed := 0
	for i := range 10 {
		limiter := a
		if i%2 == 1 {
			limiter = b
		}
		if ok, err := limiter.Allow(t.Context(), "principal:alice", 4); err != nil {
			t.Fatal(err)
		} else if ok {
			allowed++
		}
	}
	if allowed != 4 {
		t.Fatalf("shared quota allowed %d of 10 (limit 4)", allowed)
	}
}

func TestQuotaMiddlewareDimensions(t *testing.T) {
	server := miniredis.RunT(t)
	fixed := func() time.Time { return time.Unix(1700000000, 0) }
	limiter := redisstore.Limiter{Client: redis.NewClient(&redis.Options{Addr: server.Addr()}), Now: fixed}
	defer limiter.Client.Close()
	terminal := func(context.Context, *broker.Call) (*broker.Result, error) { return &broker.Result{}, nil }
	p := broker.NewPipeline(terminal, QuotaMiddleware(limiter, Quotas{PerTenant: 3, PerTool: func(context.Context, string) int { return 100 }}))
	call := func(tenant string) error {
		_, err := p.Execute(t.Context(), &broker.Call{Principal: broker.Principal{Subject: "u-" + tenant, Tenant: tenant}, Binding: broker.BindingMeta{Name: "k8s.list"}})
		return err
	}
	for range 3 {
		if err := call("orders"); err != nil {
			t.Fatal(err)
		}
	}
	if err := call("orders"); broker.Outcome(nil, err) != "rate_limited" {
		t.Fatalf("tenant quota not enforced: %v", err)
	}
	if err := call("billing"); err != nil {
		t.Fatalf("one tenant's quota throttled another: %v", err)
	}
	server.Close()
	if err := call("payments"); err == nil {
		t.Fatal("limiter outage did not fail closed")
	}
}
