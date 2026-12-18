package redisstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// Salts shares pseudonym salts between gateway replicas. The first
// replica to see a session creates its salt; the others read the same one.
type Salts struct {
	Client *redis.Client
	Prefix string
	TTL    time.Duration
}

// saltScript returns the session's salt, storing ARGV[1] first when there
// is none, and renews the TTL: one round trip, so no replica can read
// between another's create and renew.
var saltScript = redis.NewScript(`
local v = redis.call("GET", KEYS[1])
if not v then
  redis.call("SET", KEYS[1], ARGV[1], "PX", ARGV[2])
  return ARGV[1]
end
redis.call("PEXPIRE", KEYS[1], ARGV[2])
return v`)

// key hashes the session ID: the raw ID is a bearer-like value and must
// not appear in Redis key listings.
func (r Salts) key(session string) string {
	sum := sha256.Sum256([]byte(session))
	return r.Prefix + "salt:" + hex.EncodeToString(sum[:])
}

func (r Salts) Salt(ctx context.Context, session string) ([]byte, error) {
	return r.SaltWithTTL(ctx, session, r.TTL)
}

func (r Salts) SaltWithTTL(ctx context.Context, session string, ttl time.Duration) ([]byte, error) {
	if ttl <= 0 {
		ttl = time.Hour
	}
	fresh := make([]byte, 32)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}
	defer clear(fresh)
	raw, err := saltScript.Run(ctx, r.Client, []string{r.key(session)}, fresh, max(ttl.Milliseconds(), 1)).Text()
	if err != nil {
		return nil, err
	}
	salt := []byte(raw)
	if len(salt) != 32 {
		return nil, errors.New("invalid salt in redis")
	}
	return salt, nil
}

func (r Salts) Forget(ctx context.Context, session string) error {
	return r.Client.Del(ctx, r.key(session)).Err()
}
