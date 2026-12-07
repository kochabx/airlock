package redisstore

import (
	"context"
	"errors"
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

var windowIncr = redis.NewScript(`
local n = redis.call("INCR", KEYS[1])
if redis.call("PTTL", KEYS[1]) < 0 then redis.call("PEXPIRE", KEYS[1], ARGV[1]) end
return n`)

// ms is ttl in milliseconds, at least 1: PEXPIRE 0 would delete the key
// at once and a sub-millisecond TTL must not disable counting.
func ms(ttl time.Duration) int64 { return max(ttl.Milliseconds(), 1) }

func (r Counter) Incr(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	return slidingIncr.Run(ctx, r.Client, []string{r.Prefix + key}, ms(ttl)).Int64()
}

func (r Counter) IncrBy(ctx context.Context, key string, delta int64, ttl time.Duration) (int64, error) {
	return slidingIncrBy.Run(ctx, r.Client, []string{r.Prefix + key}, delta, ms(ttl)).Int64()
}

// IncrWindow counts in a fixed window (broker.WindowCounter).
func (r Counter) IncrWindow(ctx context.Context, key string, window time.Duration) (int64, error) {
	return windowIncr.Run(ctx, r.Client, []string{r.Prefix + key}, ms(window)).Int64()
}

func (r Counter) Get(ctx context.Context, key string) (int64, error) {
	n, err := r.Client.Get(ctx, r.Prefix+key).Int64()
	if errors.Is(err, redis.Nil) {
		return 0, nil
	}
	return n, err
}

func (r Counter) Reset(ctx context.Context, key string) error {
	return r.Client.Del(ctx, r.Prefix+key).Err()
}
