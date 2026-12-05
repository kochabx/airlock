package redisstore

import (
	"context"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisLimiter shares quotas between gateway replicas with a fixed
// one-second window per key.
type RedisLimiter struct {
	Client *redis.Client
	Prefix string
}

var window = redis.NewScript(`
local n = redis.call("INCR", KEYS[1])
if n == 1 then redis.call("PEXPIRE", KEYS[1], 2000) end
return n`)

func (r RedisLimiter) Allow(ctx context.Context, key string, perSecond int) (bool, error) {
	second := strconv.FormatInt(time.Now().Unix(), 10)
	n, err := window.Run(ctx, r.Client, []string{r.Prefix + "rl:" + key + ":" + second}).Int()
	if err != nil {
		return false, err
	}
	return n <= perSecond, nil
}
