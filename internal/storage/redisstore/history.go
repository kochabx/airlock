package redisstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/kochabx/airlock/internal/broker"
)

// History shares policy call history between replicas using a Redis List
// for the sliding window of entries and a Hash for the sticky taint flags,
// avoiding full-history JSON decode/encode in Lua on every append.
type History struct {
	Client *redis.Client
	Prefix string
}

func (h History) keys(session string) (string, string) {
	sum := sha256.Sum256([]byte(session))
	base := h.Prefix + "history:" + hex.EncodeToString(sum[:])
	return base + ":calls", base + ":meta"
}

var historyAppendScript = redis.NewScript(`
redis.call('RPUSH', KEYS[1], ARGV[1])
redis.call('LTRIM', KEYS[1], -tonumber(ARGV[2]), -1)
redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[3]))
if ARGV[4] == '1' then redis.call('HSET', KEYS[2], 'redacted', '1') end
if ARGV[5] == '1' then redis.call('HSET', KEYS[2], 'injection', '1') end
if redis.call('EXISTS', KEYS[2]) == 1 then redis.call('PEXPIRE', KEYS[2], tonumber(ARGV[3])) end
return 1
`)

var historyLoadScript = redis.NewScript(`
local calls = redis.call('LRANGE', KEYS[1], 0, -1)
local r = redis.call('HGET', KEYS[2], 'redacted')
local inj = redis.call('HGET', KEYS[2], 'injection')
return {calls, r == '1' and 1 or 0, inj == '1' and 1 or 0}
`)

func (h History) Load(ctx context.Context, session string) (broker.HistorySnapshot, error) {
	out := broker.HistorySnapshot{Calls: []broker.HistoryEntry{}}
	callsKey, metaKey := h.keys(session)
	res, err := historyLoadScript.Run(ctx, h.Client, []string{callsKey, metaKey}).Slice()
	if err != nil {
		return out, err
	}
	if len(res) != 3 {
		return out, nil
	}
	if items, ok := res[0].([]any); ok && len(items) > 0 {
		out.Calls = make([]broker.HistoryEntry, 0, len(items))
		for _, item := range items {
			s, ok := item.(string)
			if !ok {
				continue
			}
			var entry broker.HistoryEntry
			if err := json.Unmarshal([]byte(s), &entry); err != nil {
				return out, err
			}
			out.Calls = append(out.Calls, entry)
		}
	}
	if v, ok := res[1].(int64); ok && v == 1 {
		out.Redacted = true
	}
	if v, ok := res[2].(int64); ok && v == 1 {
		out.Injection = true
	}
	return out, nil
}

func (h History) Append(ctx context.Context, session string, e broker.HistoryEntry, size int, idle time.Duration) error {
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	callsKey, metaKey := h.keys(session)
	redacted, injection := "0", "0"
	if e.Redacted {
		redacted = "1"
	}
	if e.Injection {
		injection = "1"
	}
	return historyAppendScript.Run(
		ctx,
		h.Client,
		[]string{callsKey, metaKey},
		string(raw),
		max(size, 1),
		max(idle.Milliseconds(), 1),
		redacted,
		injection,
	).Err()
}
