package redisstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/kochabx/airlock/internal/broker"
)

// History shares policy call history between replicas. One key per session
// holds {"calls": [...], "redacted", "injection"}; a Lua script appends,
// trims to the window, keeps the sticky flags and renews the idle TTL in
// one atomic step.
type History struct {
	Client *redis.Client
	Prefix string
}

func (h History) key(session string) string {
	sum := sha256.Sum256([]byte(session))
	return h.Prefix + "history:" + hex.EncodeToString(sum[:])
}

var historyScript = redis.NewScript(`
local raw = redis.call('GET', KEYS[1])
local h = {calls = {}, redacted = false, injection = false}
if raw then h = cjson.decode(raw) end
if type(h.calls) ~= 'table' then h.calls = {} end
local e = cjson.decode(ARGV[1])
table.insert(h.calls, e)
local size = tonumber(ARGV[2])
while #h.calls > size do table.remove(h.calls, 1) end
h.redacted = (h.redacted == true) or (e.redacted == true)
h.injection = (h.injection == true) or (e.injection == true)
redis.call('SET', KEYS[1], cjson.encode(h), 'PX', tonumber(ARGV[3]))
return 1
`)

func (h History) Load(ctx context.Context, session string) (broker.HistorySnapshot, error) {
	out := broker.HistorySnapshot{Calls: []broker.HistoryEntry{}}
	raw, err := h.Client.Get(ctx, h.key(session)).Bytes()
	if errors.Is(err, redis.Nil) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	var stored struct {
		Calls     jsontext.Value `json:"calls"` // cjson encodes an empty table as {}
		Redacted  bool           `json:"redacted"`
		Injection bool           `json:"injection"`
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		return out, err
	}
	out.Redacted, out.Injection = stored.Redacted, stored.Injection
	// Decode the calls once, straight from the stored bytes.
	if stored.Calls.Kind() == '[' {
		if err := json.Unmarshal(stored.Calls, &out.Calls); err != nil {
			return out, err
		}
	}
	return out, nil
}

func (h History) Append(ctx context.Context, session string, e broker.HistoryEntry, size int, idle time.Duration) error {
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return historyScript.Run(ctx, h.Client, []string{h.key(session)}, string(raw), max(size, 1), max(idle.Milliseconds(), 1)).Err()
}
