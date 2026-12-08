package session

import (
	"context"
	"errors"
	"github.com/kochabx/airlock/internal/broker"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	maxActivated  = 128
	activationTTL = 30 * time.Minute

	// memory store bound on activation keys
	maxActivationKeys = 1024
)

// MemorySessions keeps session state in this process (one replica).
type Memory struct {
	mu          sync.Mutex
	activated   map[string]activationEntry
	mcpSessions map[string]time.Time
	artifacts   map[string]memoryArtifact // by owner + "\x00" + id
	seq         uint64
}

type activationEntry struct {
	names   map[string]bool
	expires time.Time
}

type memoryArtifact struct {
	raw     []byte
	owner   string
	seq     uint64
	expires time.Time
}

func (m *Memory) Activated(_ context.Context, key string) (map[string]bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.activated[key]
	if time.Now().After(e.expires) {
		delete(m.activated, key)
		return nil, nil
	}
	out := make(map[string]bool, len(e.names))
	for name := range e.names {
		out[name] = true
	}
	return out, nil
}

func (m *Memory) Activate(_ context.Context, key string, names []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activated == nil {
		m.activated = map[string]activationEntry{}
	}
	now := time.Now()
	for k, e := range m.activated {
		if now.After(e.expires) {
			delete(m.activated, k)
		}
	}
	e, ok := m.activated[key]
	if !ok && len(m.activated) >= maxActivationKeys {
		return errors.New("activation capacity reached")
	}
	if e.names == nil {
		e.names = map[string]bool{}
	}
	for _, name := range names {
		if len(e.names) < maxActivated {
			e.names[name] = true
		}
	}
	e.expires = now.Add(activationTTL)
	m.activated[key] = e
	return nil
}

func (m *Memory) SaveArtifact(_ context.Context, id, owner string, raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.artifacts == nil {
		m.artifacts = map[string]memoryArtifact{}
	}
	now := time.Now()
	for k, a := range m.artifacts {
		if now.After(a.expires) {
			delete(m.artifacts, k)
		}
	}
	m.seq++
	m.artifacts[owner+"\x00"+id] = memoryArtifact{raw: raw, owner: owner, seq: m.seq, expires: now.Add(broker.ArtifactTTL)}
	m.evictOldest(func(a memoryArtifact) bool { return a.owner == owner }, broker.MaxOwnerArtifacts)
	m.evictOldest(func(memoryArtifact) bool { return true }, broker.MaxArtifacts)
	return nil
}

// evictOldest drops the oldest artifacts matching keep until at most limit
// remain. The store holds at most MaxArtifacts+1 entries, so a scan is cheap.
func (m *Memory) evictOldest(match func(memoryArtifact) bool, limit int) {
	for {
		count, oldest, oldestSeq := 0, "", uint64(0)
		for k, a := range m.artifacts {
			if !match(a) {
				continue
			}
			count++
			if oldest == "" || a.seq < oldestSeq {
				oldest, oldestSeq = k, a.seq
			}
		}
		if count <= limit {
			return
		}
		delete(m.artifacts, oldest)
	}
}

func (m *Memory) LoadArtifact(_ context.Context, id, owner string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.artifacts[owner+"\x00"+id]
	if !ok || time.Now().After(a.expires) {
		return nil, broker.ErrArtifactGone
	}
	return a.raw, nil
}

// RedisSessions shares session state across replicas.
type Redis struct {
	Client *redis.Client
	// Prefix namespaces every key (the gateway passes "airlock:").
	Prefix string
}

func (r Redis) Activated(ctx context.Context, key string) (map[string]bool, error) {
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

func (r Redis) Activate(ctx context.Context, key string, names []string) error {
	args := make([]any, 0, len(names)+2)
	for _, name := range names {
		args = append(args, name)
	}
	args = append(args, maxActivated, int(activationTTL.Seconds()))
	return activateScript.Run(ctx, r.Client, []string{r.Prefix + key}, args...).Err()
}

// Artifact keys carry the owner as a Redis Cluster hash tag, so one owner's
// data and index share a slot and saveArtifactScript stays atomic there.
func (r Redis) artifactKey(owner, id string) string {
	return r.Prefix + "artifact:{" + owner + "}:" + id
}

func (r Redis) ownerIndex(owner string) string { return r.Prefix + "artifacts:{" + owner + "}" }

// globalIndex orders every artifact by save time for the store-wide bound.
func (r Redis) globalIndex() string { return r.Prefix + "artifacts:all" }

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

func (r Redis) SaveArtifact(ctx context.Context, id, owner string, raw []byte) error {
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

func (r Redis) LoadArtifact(ctx context.Context, id, owner string) ([]byte, error) {
	raw, err := r.Client.Get(ctx, r.artifactKey(owner, id)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, broker.ErrArtifactGone
	}
	return raw, err
}

// LoadArtifactRange reads the half-open byte range [start, end).
func (m *Memory) LoadArtifactRange(ctx context.Context, id, owner string, start, end int) ([]byte, error) {
	raw, err := m.LoadArtifact(ctx, id, owner)
	if err != nil {
		return nil, err
	}
	return raw[min(start, len(raw)):min(end, len(raw))], nil
}

func (r Redis) LoadArtifactRange(ctx context.Context, id, owner string, start, end int) ([]byte, error) {
	raw, err := r.Client.GetRange(ctx, r.artifactKey(owner, id), int64(start), int64(end-1)).Bytes()
	if err == nil && len(raw) == 0 {
		return nil, broker.ErrArtifactGone
	}
	return raw, err
}
