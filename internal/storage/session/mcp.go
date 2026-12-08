package session

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

const (
	mcpSessionTTL  = 30 * time.Minute
	maxMCPSessions = 4096
)

func (m *Memory) RegisterMCP(ctx context.Context, subject, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now()
	for key, expires := range m.mcpSessions {
		if !now.Before(expires) {
			delete(m.mcpSessions, key)
		}
	}
	if len(m.mcpSessions) >= maxMCPSessions {
		return errors.New("MCP session capacity reached")
	}
	if m.mcpSessions == nil {
		m.mcpSessions = make(map[string]time.Time)
	}
	m.mcpSessions[mcpSessionKey(subject, id)] = now.Add(mcpSessionTTL)
	return nil
}

func (m *Memory) TouchMCP(ctx context.Context, subject, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	key := mcpSessionKey(subject, id)
	now := time.Now()
	if !now.Before(m.mcpSessions[key]) {
		delete(m.mcpSessions, key)
		return false, nil
	}
	m.mcpSessions[key] = now.Add(mcpSessionTTL)
	return true, nil
}

func (m *Memory) DeleteMCP(ctx context.Context, subject, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	key := mcpSessionKey(subject, id)
	expires := m.mcpSessions[key]
	delete(m.mcpSessions, key)
	return time.Now().Before(expires), nil
}

func (r Redis) RegisterMCP(ctx context.Context, subject, id string) error {
	return r.Client.Set(ctx, r.Prefix+mcpSessionKey(subject, id), "1", mcpSessionTTL).Err()
}

func (r Redis) TouchMCP(ctx context.Context, subject, id string) (bool, error) {
	return r.Client.Expire(ctx, r.Prefix+mcpSessionKey(subject, id), mcpSessionTTL).Result()
}

func (r Redis) DeleteMCP(ctx context.Context, subject, id string) (bool, error) {
	n, err := r.Client.Del(ctx, r.Prefix+mcpSessionKey(subject, id)).Result()
	return n != 0, err
}

func mcpSessionKey(subject, id string) string {
	digest := sha256.Sum256([]byte(id + "/" + subject))
	return "mcp-session:" + hex.EncodeToString(digest[:])
}
