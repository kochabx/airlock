package redisstore

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisCounter shares counters between replicas.
type RedisCounter struct {
	Client *redis.Client
	Prefix string
}

var slidingIncr = redis.NewScript(`
local n = redis.call("INCR", KEYS[1])
redis.call("PEXPIRE", KEYS[1], ARGV[1])
return n`)

func (r RedisCounter) Incr(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	return slidingIncr.Run(ctx, r.Client, []string{r.Prefix + key}, ttl.Milliseconds()).Int64()
}

func (r RedisCounter) Get(ctx context.Context, key string) (int64, error) {
	n, err := r.Client.Get(ctx, r.Prefix+key).Int64()
	if err == redis.Nil {
		return 0, nil
	}
	return n, err
}

func (r RedisCounter) Reset(ctx context.Context, key string) error {
	return r.Client.Del(ctx, r.Prefix+key).Err()
}
