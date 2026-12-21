package redisstore

import (
	"context"
	"encoding/json/v2"
	"errors"
	"strings"

	"github.com/redis/go-redis/v9"

	"github.com/kochabx/airlock/internal/broker"
)

// Drift shares drift marks between replicas: each mark is a field of
// the hash <prefix>drift:upstream:<upstream>, and new marks are announced on the
// <prefix>drift channel so other replicas pause the server at once.
type Drift struct {
	Client *redis.Client
	Prefix string
}

func (r Drift) key(server string) string { return r.Prefix + "drift:upstream:" + server }
func (r Drift) index() string            { return r.Prefix + "drift:active" }
func (r Drift) channel() string          { return r.Prefix + "drift" }

func (r Drift) Report(ctx context.Context, mark broker.DriftMark) error {
	raw, err := json.Marshal(mark)
	if err != nil {
		return err
	}
	pipe := r.Client.TxPipeline()
	pipe.HSet(ctx, r.key(mark.Upstream), mark.Tool, raw)
	pipe.SAdd(ctx, r.index(), mark.Upstream)
	pipe.Publish(ctx, r.channel(), raw)
	_, err = pipe.Exec(ctx)
	return err
}

func (r Drift) Marks(ctx context.Context, server string) ([]broker.DriftMark, error) {
	values, err := r.Client.HGetAll(ctx, r.key(server)).Result()
	if err != nil {
		return nil, err
	}
	var out []broker.DriftMark
	for _, raw := range values {
		var mark broker.DriftMark
		if err := json.Unmarshal([]byte(raw), &mark); err != nil {
			return nil, err
		}
		out = append(out, mark)
	}
	return out, nil
}

// Clear removes the marks and announces a resume (a mark with only
// Upstream) so every replica unpauses the server.
func (r Drift) Clear(ctx context.Context, server string) error {
	raw, err := json.Marshal(broker.DriftMark{Upstream: server})
	if err != nil {
		return err
	}
	pipe := r.Client.TxPipeline()
	pipe.Del(ctx, r.key(server))
	pipe.SRem(ctx, r.index(), server)
	pipe.Publish(ctx, r.channel(), raw)
	_, err = pipe.Exec(ctx)
	return err
}

// Watch delivers marks published on the drift channel. go-redis
// resubscribes after a dropped connection; marks published meanwhile were
// missed, so on every resubscription Watch replays the stored marks of all
// servers (a missed resume leaves a server paused, the safe side).
func (r Drift) Watch(ctx context.Context, f func(broker.DriftMark)) error {
	sub := r.Client.Subscribe(ctx, r.channel())
	defer sub.Close()
	if _, err := sub.Receive(ctx); err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil
		}
		return err
	}
	if err := r.migrateIndex(ctx); err != nil {
		return err
	}
	// Receive consumed the first confirmation: replay for it here; later
	// confirmations (reconnects) arrive on the channel.
	if err := r.replay(ctx, f); err != nil && ctx.Err() == nil {
		return err
	}
	messages := sub.ChannelWithSubscriptions()
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-messages:
			if !ok {
				return errors.New("redis drift subscription closed")
			}
			switch m := msg.(type) {
			case *redis.Subscription:
				if m.Kind == "subscribe" {
					if err := r.replay(ctx, f); err != nil && ctx.Err() == nil {
						return err
					}
				}
			case *redis.Message:
				var mark broker.DriftMark
				if json.Unmarshal([]byte(m.Payload), &mark) == nil {
					f(mark)
				}
			}
		}
	}
}

var indexLegacyDrift = redis.NewScript(`
if redis.call("EXISTS", KEYS[1]) == 1 then
 return redis.call("SADD", KEYS[2], ARGV[1])
end
return 0
`)

// migrateIndex preserves marks written before the active set was introduced.
func (r Drift) migrateIndex(ctx context.Context) error {
	migrated := r.index() + ":migrated"
	exists, err := r.Client.Exists(ctx, migrated).Result()
	if err != nil || exists != 0 {
		return err
	}
	prefix := r.key("")
	keys := r.Client.Scan(ctx, 0, prefix+"*", 100).Iterator()
	for key := range keys.Vals(ctx) {
		server := strings.TrimPrefix(key, prefix)
		if err := indexLegacyDrift.Run(ctx, r.Client, []string{key, r.index()}, server).Err(); err != nil {
			return err
		}
	}
	if err := keys.Err(); err != nil {
		return err
	}
	return r.Client.Set(ctx, migrated, "1", 0).Err()
}

// replay delivers every stored mark.
func (r Drift) replay(ctx context.Context, f func(broker.DriftMark)) error {
	iter := r.Client.SScan(ctx, r.index(), 0, "*", 100).Iterator()
	for server := range iter.Vals(ctx) {
		values, err := r.Client.HGetAll(ctx, r.key(server)).Result()
		if err != nil {
			return err
		}
		for _, raw := range values {
			var mark broker.DriftMark
			if json.Unmarshal([]byte(raw), &mark) == nil {
				f(mark)
			}
		}
	}
	return iter.Err()
}
