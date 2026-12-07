package storage

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisSalts shares pseudonym salts between gateway replicas. The first
// replica to see a session creates its salt; the others read the same one.
type RedisSalts struct {
	Client *redis.Client
	Prefix string
	TTL    time.Duration
}

func (r RedisSalts) Salt(ctx context.Context, session string) ([]byte, error) {
	key := r.Prefix + "salt:" + session
	ttl := r.TTL
	if ttl <= 0 {
		ttl = time.Hour
	}
	fresh := make([]byte, 32)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}
	if _, err := r.Client.SetNX(ctx, key, fresh, ttl).Result(); err != nil {
		return nil, err
	}
	salt, err := r.Client.GetEx(ctx, key, ttl).Bytes()
	if err != nil {
		return nil, err
	}
	if len(salt) != 32 {
		return nil, errors.New("invalid salt in redis")
	}
	return salt, nil
}

func (r RedisSalts) Forget(ctx context.Context, session string) error {
	return r.Client.Del(ctx, r.Prefix+"salt:"+session).Err()
}
