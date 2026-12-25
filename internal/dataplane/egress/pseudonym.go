package egress

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"sync"
	"time"
)

// MemorySalts is a process-local SaltStore. It holds at most MaxSessions
// salts (evicting the one closest to expiry), sweeps expired salts at most
// once a minute and wipes every salt it drops.
type MemorySalts struct {
	TTL         time.Duration
	MaxSessions int // default 10000
	mu          sync.Mutex
	salts       map[string]memorySalt
	swept       time.Time
}

type memorySalt struct {
	value   []byte
	expires time.Time
}

const saltSweepEvery = time.Minute

func (m *MemorySalts) Salt(ctx context.Context, session string) ([]byte, error) {
	return m.SaltWithTTL(ctx, session, m.TTL)
}

func (m *MemorySalts) SaltWithTTL(_ context.Context, session string, ttl time.Duration) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if m.salts == nil {
		m.salts = map[string]memorySalt{}
	}
	if ttl <= 0 {
		ttl = time.Hour
	}
	salt, ok := m.salts[session]
	if ok && now.After(salt.expires) {
		m.drop(session)
		ok = false
	}
	if !ok {
		if now.Sub(m.swept) >= saltSweepEvery {
			m.swept = now
			for id, s := range m.salts {
				if now.After(s.expires) {
					m.drop(id)
				}
			}
		}
		if limit := cmp.Or(m.MaxSessions, 10000); len(m.salts) >= limit {
			oldest, at := "", time.Time{}
			for id, s := range m.salts {
				if oldest == "" || s.expires.Before(at) {
					oldest, at = id, s.expires
				}
			}
			m.drop(oldest)
		}
		salt.value = make([]byte, 32)
		if _, err := rand.Read(salt.value); err != nil {
			return nil, err
		}
	}
	salt.expires = now.Add(ttl)
	m.salts[session] = salt
	// A copy: drop zeroes the stored bytes, possibly while a caller is
	// still deriving pseudonyms from what it was handed.
	return bytes.Clone(salt.value), nil
}

// drop forgets a salt and overwrites its bytes.
func (m *MemorySalts) drop(session string) {
	if s, ok := m.salts[session]; ok {
		clear(s.value)
		delete(m.salts, session)
	}
}

func (m *MemorySalts) Forget(_ context.Context, session string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.drop(session)
	return nil
}
