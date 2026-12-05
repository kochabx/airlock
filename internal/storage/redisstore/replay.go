package redisstore

import (
	"context"
	"github.com/redis/go-redis/v9"
	"time"
)

// RedisReplay shares used codes between replicas.
type RedisReplay struct {
	Client *redis.Client
	Prefix string
}

func (r RedisReplay) Claim(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	return r.Client.SetNX(ctx, r.Prefix+"totp:"+key, 1, ttl).Result()
}
