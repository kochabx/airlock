package redisstore

import (
	"context"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// Limiter shares quotas between gateway replicas with a fixed
// one-second window per key.
type Limiter struct {
	Client *redis.Client
	Prefix string
	Now    func() time.Time
}

var window = redis.NewScript(`
local n = redis.call("INCR", KEYS[1])
if n == 1 then redis.call("PEXPIRE", KEYS[1], 2000) end
return n`)

func (r Limiter) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r Limiter) Allow(ctx context.Context, key string, perSecond int) (bool, error) {
	return r.allowAt(ctx, key, perSecond, r.now())
}

func (r Limiter) allowAt(ctx context.Context, key string, perSecond int, at time.Time) (bool, error) {
	second := strconv.FormatInt(at.Unix(), 10)
	n, err := window.Run(ctx, r.Client, []string{r.Prefix + "rl:" + key + ":" + second}).Int()
	return n <= perSecond && err == nil, err
}

// AllowWait lets read calls try the next Redis window if it starts within
// maxWait. Every retry still competes for capacity in the shared counter.
func (r Limiter) AllowWait(ctx context.Context, key string, perSecond int, maxWait time.Duration) (bool, error) {
	deadline := time.Now().Add(maxWait)
	for {
		at := r.now()
		ok, err := r.allowAt(ctx, key, perSecond, at)
		if ok || err != nil {
			return ok, err
		}
		delay := time.Second - time.Duration(at.Nanosecond())
		if delay >= time.Until(deadline) {
			return false, nil
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false, ctx.Err()
		case <-timer.C:
			if !time.Now().Before(deadline) {
				return false, nil
			}
		}
	}
}
