package memstore

import (
	"bytes"
	"context"
	"errors"
	"github.com/kochabx/airlock/internal/broker"
	"sync"
	"time"
)

const (
	maxActivated  = 128
	activationTTL = 30 * time.Minute

	// memory store bound on activation keys
	maxActivationKeys = 1024
)

// MemorySessions keeps session state in this process (one replica).
type Sessions struct {
	activationMu sync.Mutex
	mcpMu        sync.Mutex
	artifactMu   sync.Mutex
	activated    map[string]activationEntry
	mcpSessions  map[string]time.Time
	artifacts    map[string]memoryArtifact // by owner + "\x00" + id
	seq          uint64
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

func (m *Sessions) Activated(_ context.Context, key string) (map[string]bool, error) {
	m.activationMu.Lock()
	defer m.activationMu.Unlock()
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

func (m *Sessions) Activate(_ context.Context, key string, names []string) error {
	m.activationMu.Lock()
	defer m.activationMu.Unlock()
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

func (m *Sessions) SaveArtifact(_ context.Context, id, owner string, raw []byte) error {
	m.artifactMu.Lock()
	defer m.artifactMu.Unlock()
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
	m.artifacts[owner+"\x00"+id] = memoryArtifact{raw: bytes.Clone(raw), owner: owner, seq: m.seq, expires: now.Add(broker.ArtifactTTL)}
	m.evictOldest(func(a memoryArtifact) bool { return a.owner == owner }, broker.MaxOwnerArtifacts)
	m.evictOldest(func(memoryArtifact) bool { return true }, broker.MaxArtifacts)
	return nil
}

// evictOldest drops the oldest artifacts matching keep until at most limit
// remain. The store holds at most MaxArtifacts+1 entries, so a scan is cheap.
func (m *Sessions) evictOldest(match func(memoryArtifact) bool, limit int) {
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

func (m *Sessions) LoadArtifact(_ context.Context, id, owner string) ([]byte, error) {
	m.artifactMu.Lock()
	defer m.artifactMu.Unlock()
	a, ok := m.artifacts[owner+"\x00"+id]
	if !ok || time.Now().After(a.expires) {
		return nil, broker.ErrArtifactGone
	}
	return bytes.Clone(a.raw), nil
}

// LoadArtifactRange reads the half-open byte range [start, end).
func (m *Sessions) LoadArtifactRange(ctx context.Context, id, owner string, start, end int) ([]byte, error) {
	raw, err := m.LoadArtifact(ctx, id, owner)
	if err != nil {
		return nil, err
	}
	from := max(0, min(start, len(raw)))
	to := max(from, min(end, len(raw)))
	return raw[from:to], nil
}
