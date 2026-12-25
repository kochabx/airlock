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

var batchWindow = redis.NewScript(`
for i = 1, #KEYS do
  local n = redis.call("INCR", KEYS[i])
  if n == 1 then redis.call("PEXPIRE", KEYS[i], 2000) end
  if n > tonumber(ARGV[i]) then return i - 1 end
end
return -1`)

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

// AllowBatch checks multiple quota keys in a single Redis round trip,
// returning -1 if all are within limits or the 0-based index of the first
// exceeded key.
func (r Limiter) AllowBatch(ctx context.Context, keys []string, limits []int) (int, error) {
	if len(keys) == 0 {
		return -1, nil
	}
	second := strconv.FormatInt(r.now().Unix(), 10)
	redisKeys := make([]string, len(keys))
	args := make([]any, len(limits))
	for i, k := range keys {
		redisKeys[i] = r.Prefix + "rl:" + k + ":" + second
		args[i] = limits[i]
	}
	return batchWindow.Run(ctx, r.Client, redisKeys, args...).Int()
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
