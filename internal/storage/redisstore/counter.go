package redisstore

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"
)

// Counter shares counters between replicas.
type Counter struct {
	Client *redis.Client
	Prefix string
}

var slidingIncr = redis.NewScript(`
local n = redis.call("INCR", KEYS[1])
redis.call("PEXPIRE", KEYS[1], ARGV[1])
return n`)

var slidingIncrBy = redis.NewScript(`
local n = redis.call("INCRBY", KEYS[1], ARGV[1])
redis.call("PEXPIRE", KEYS[1], ARGV[2])
return n`)

func (r Counter) Incr(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	return slidingIncr.Run(ctx, r.Client, []string{r.Prefix + key}, ttl.Milliseconds()).Int64()
}

func (r Counter) IncrBy(ctx context.Context, key string, delta int64, ttl time.Duration) (int64, error) {
	return slidingIncrBy.Run(ctx, r.Client, []string{r.Prefix + key}, delta, ttl.Milliseconds()).Int64()
}

func (r Counter) Get(ctx context.Context, key string) (int64, error) {
	n, err := r.Client.Get(ctx, r.Prefix+key).Int64()
	if err == redis.Nil {
		return 0, nil
	}
	return n, err
}

func (r Counter) Reset(ctx context.Context, key string) error {
	return r.Client.Del(ctx, r.Prefix+key).Err()
}
