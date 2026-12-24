package redisstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/redis/go-redis/v9"
	"time"
)

const (
	maxActivated  = 128
	activationTTL = 30 * time.Minute
)

// RedisSessions shares session state across replicas.
type Sessions struct {
	Client *redis.Client
	// Prefix namespaces every key (the gateway passes "airlock:").
	Prefix string
}

func (r Sessions) Activated(ctx context.Context, key string) (map[string]bool, error) {
	names, err := r.Client.SMembers(ctx, r.Prefix+key).Result()
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(names))
	for _, name := range names {
		out[name] = true
	}
	return out, nil
}

// activateScript makes the capacity check and expiry atomic across replicas.
var activateScript = redis.NewScript(`for i=1,#ARGV-2 do
if redis.call('SCARD',KEYS[1]) < tonumber(ARGV[#ARGV-1]) then redis.call('SADD',KEYS[1],ARGV[i]) end
end
redis.call('EXPIRE',KEYS[1],ARGV[#ARGV])
return 1`)

func (r Sessions) Activate(ctx context.Context, key string, names []string) error {
	args := make([]any, 0, len(names)+2)
	for _, name := range names {
		args = append(args, name)
	}
	args = append(args, maxActivated, int(activationTTL.Seconds()))
	return activateScript.Run(ctx, r.Client, []string{r.Prefix + key}, args...).Err()
}

// Artifact keys carry the owner as a Sessions Cluster hash tag, so one owner's
// data and index share a slot and saveArtifactScript stays atomic there.
func (r Sessions) artifactKey(owner, id string) string {
	return r.Prefix + "artifact:{" + owner + "}:" + id
}

func (r Sessions) ownerIndex(owner string) string { return r.Prefix + "artifacts:{" + owner + "}" }

// globalIndex orders every artifact by save time for the store-wide bound.
func (r Sessions) globalIndex() string { return r.Prefix + "artifacts:all" }

// saveArtifactScript bounds each owner to its newest MaxOwnerArtifacts.
var saveArtifactScript = redis.NewScript(`
redis.call('SET',KEYS[1],ARGV[1],'EX',ARGV[2])
redis.call('RPUSH',KEYS[2],KEYS[1])
while redis.call('LLEN',KEYS[2]) > tonumber(ARGV[3]) do redis.call('DEL',redis.call('LPOP',KEYS[2])) end
redis.call('EXPIRE',KEYS[2],ARGV[2])
return 1`)

// trimGlobalScript records an artifact in the store-wide index, forgets
// expired entries and returns the keys beyond the bound for deletion.
var trimGlobalScript = redis.NewScript(`
local now=tonumber(ARGV[2])
redis.call('ZADD',KEYS[1],now,ARGV[1])
redis.call('ZREMRANGEBYSCORE',KEYS[1],'-inf',now-tonumber(ARGV[3]))
redis.call('PEXPIRE',KEYS[1],ARGV[3])
local over=redis.call('ZCARD',KEYS[1])-tonumber(ARGV[4])
if over<=0 then return {} end
local evicted=redis.call('ZRANGE',KEYS[1],0,over-1)
redis.call('ZREMRANGEBYRANK',KEYS[1],0,over-1)
return evicted`)

func (r Sessions) SaveArtifact(ctx context.Context, id, owner string, raw []byte) error {
	key, ttl := r.artifactKey(owner, id), int(broker.ArtifactTTL.Seconds())
	if err := saveArtifactScript.Run(ctx, r.Client, []string{key, r.ownerIndex(owner)},
		raw, ttl, broker.MaxOwnerArtifacts).Err(); err != nil {
		return err
	}
	evicted, err := trimGlobalScript.Run(ctx, r.Client, []string{r.globalIndex()},
		key, time.Now().UnixMilli(), broker.ArtifactTTL.Milliseconds(), broker.MaxArtifacts).StringSlice()
	if err != nil {
		return err
	}
	// Each evicted key lives in its owner's slot: delete them one by one.
	for _, k := range evicted {
		if err := r.Client.Del(ctx, k).Err(); err != nil {
			return err
		}
	}
	return nil
}

func (r Sessions) LoadArtifact(ctx context.Context, id, owner string) ([]byte, error) {
	raw, err := r.Client.Get(ctx, r.artifactKey(owner, id)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, broker.ErrArtifactGone
	}
	return raw, err
}

func (r Sessions) LoadArtifactRange(ctx context.Context, id, owner string, start, end int) ([]byte, error) {
	key := r.artifactKey(owner, id)
	if start < 0 {
		start = 0
	}
	if end <= start {
		n, err := r.Client.Exists(ctx, key).Result()
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, broker.ErrArtifactGone
		}
		return []byte{}, nil
	}
	raw, err := r.Client.GetRange(ctx, key, int64(start), int64(end-1)).Bytes()
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		n, exErr := r.Client.Exists(ctx, key).Result()
		if exErr != nil {
			return nil, exErr
		}
		if n == 0 {
			return nil, broker.ErrArtifactGone
		}
		return []byte{}, nil
	}
	return raw, nil
}

const mcpSessionTTL = 30 * time.Minute

func (r Sessions) RegisterMCP(ctx context.Context, subject, id string) error {
	return r.Client.Set(ctx, r.Prefix+mcpSessionKey(subject, id), "1", mcpSessionTTL).Err()
}

func (r Sessions) TouchMCP(ctx context.Context, subject, id string) (bool, error) {
	return r.Client.Expire(ctx, r.Prefix+mcpSessionKey(subject, id), mcpSessionTTL).Result()
}

func (r Sessions) DeleteMCP(ctx context.Context, subject, id string) (bool, error) {
	n, err := r.Client.Del(ctx, r.Prefix+mcpSessionKey(subject, id)).Result()
	return n != 0, err
}

func mcpSessionKey(subject, id string) string {
	digest := sha256.Sum256([]byte(id + "/" + subject))
	return broker.MCPSessionKeyPrefix + hex.EncodeToString(digest[:])
}
