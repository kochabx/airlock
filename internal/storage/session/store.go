package session

import (
	"context"
	"errors"
	"github.com/redis/go-redis/v9"
	"sync"
	"time"
)

const (
	maxActivated      = 128
	activationTTL     = 30 * time.Minute
	ArtifactTTL       = 5 * time.Minute
	maxOwnerArtifacts = 8
	// memory store bounds
	maxActivationKeys = 1024
	maxArtifacts      = 256
)

var errArtifactGone = errors.New("artifact expired or unavailable")

// MemorySessions keeps session state in this process (one replica).
type MemorySessions struct {
	mu        sync.Mutex
	activated map[string]activationEntry
	artifacts map[string]memoryArtifact
}

type activationEntry struct {
	names   map[string]bool
	expires time.Time
}

type memoryArtifact struct {
	raw     []byte
	expires time.Time
}

func (m *MemorySessions) Activated(_ context.Context, key string) (map[string]bool, error) {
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

func (m *MemorySessions) Activate(_ context.Context, key string, names []string) error {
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

func (m *MemorySessions) SaveArtifact(_ context.Context, id, _ string, raw []byte) error {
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
	if len(m.artifacts) >= maxArtifacts {
		return errors.New("artifact capacity reached")
	}
	m.artifacts[id] = memoryArtifact{raw: raw, expires: now.Add(ArtifactTTL)}
	return nil
}

func (m *MemorySessions) LoadArtifact(_ context.Context, id string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.artifacts[id]
	if !ok || time.Now().After(a.expires) {
		return nil, errArtifactGone
	}
	return a.raw, nil
}

// RedisSessions shares session state across replicas.
type RedisSessions struct {
	Client *redis.Client
}

func (r RedisSessions) Activated(ctx context.Context, key string) (map[string]bool, error) {
	names, err := r.Client.SMembers(ctx, key).Result()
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

func (r RedisSessions) Activate(ctx context.Context, key string, names []string) error {
	args := make([]any, 0, len(names)+2)
	for _, name := range names {
		args = append(args, name)
	}
	args = append(args, maxActivated, int(activationTTL.Seconds()))
	return activateScript.Run(ctx, r.Client, []string{key}, args...).Err()
}

// saveArtifactScript bounds each owner to the newest maxOwnerArtifacts.
var saveArtifactScript = redis.NewScript(`
redis.call('SET',KEYS[1],ARGV[1],'EX',ARGV[2])
redis.call('RPUSH',KEYS[2],KEYS[1])
while redis.call('LLEN',KEYS[2]) > tonumber(ARGV[3]) do redis.call('DEL',redis.call('LPOP',KEYS[2])) end
redis.call('EXPIRE',KEYS[2],ARGV[2])
return 1`)

func (r RedisSessions) SaveArtifact(ctx context.Context, id, owner string, raw []byte) error {
	return saveArtifactScript.Run(ctx, r.Client, []string{"airlock:artifact:" + id, owner + ":artifacts"},
		raw, int(ArtifactTTL.Seconds()), maxOwnerArtifacts).Err()
}

func (r RedisSessions) LoadArtifact(ctx context.Context, id string) ([]byte, error) {
	raw, err := r.Client.Get(ctx, "airlock:artifact:"+id).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, errArtifactGone
	}
	return raw, err
}
