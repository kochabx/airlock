package redisstore

import (
	"context"
	"encoding/json/v2"
	"errors"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/redis/go-redis/v9"
)

type SyncStatus struct {
	Client *redis.Client
	Prefix string
}

func (c *Conn) SyncStatus() SyncStatus { return SyncStatus{Client: c.client, Prefix: Prefix} }

func (r SyncStatus) Report(ctx context.Context, st controlplane.ReplicaSyncStatus, ttl time.Duration) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = r.Client.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.Set(ctx, r.Prefix+"sync:replica:"+st.ReplicaID, data, ttl)
		p.SAdd(ctx, r.Prefix+"sync:replicas", st.ReplicaID)
		return nil
	})
	return err
}

func (r SyncStatus) Remove(ctx context.Context, id string) error {
	_, err := r.Client.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.Del(ctx, r.Prefix+"sync:replica:"+id)
		p.SRem(ctx, r.Prefix+"sync:replicas", id)
		return nil
	})
	return err
}

// A concurrent heartbeat may have recreated the key since MGET.
var pruneReplica = redis.NewScript(`
if redis.call("EXISTS", KEYS[1]) == 0 then
	return redis.call("SREM", KEYS[2], ARGV[1])
end
return 0
`)

func (r SyncStatus) List(ctx context.Context) ([]controlplane.ReplicaSyncStatus, error) {
	index := r.Prefix + "sync:replicas"
	ids, err := r.Client.SMembers(ctx, index).Result()
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i] = r.Prefix + "sync:replica:" + id
	}
	values, err := r.Client.MGet(ctx, keys...).Result()
	if err != nil {
		return nil, err
	}
	out := make([]controlplane.ReplicaSyncStatus, 0, len(ids))
	for i, raw := range values {
		if raw == nil {
			_ = pruneReplica.Run(ctx, r.Client, []string{keys[i], index}, ids[i]).Err()
			continue
		}
		value, ok := raw.(string)
		if !ok {
			continue
		}
		var st controlplane.ReplicaSyncStatus
		if err := json.Unmarshal([]byte(value), &st); err != nil || st.ReplicaID != ids[i] {
			continue
		}
		out = append(out, st)
	}
	return out, nil
}

func (r SyncStatus) BumpEpoch(ctx context.Context) (uint64, error) {
	n, err := r.Client.Incr(ctx, r.Prefix+"sync:epoch").Result()
	if err != nil {
		return 0, err
	}
	if n < 0 {
		return 0, errors.New("sync epoch overflowed")
	}
	return uint64(n), nil
}

func (r SyncStatus) CurrentEpoch(ctx context.Context) (uint64, error) {
	n, err := r.Client.Get(ctx, r.Prefix+"sync:epoch").Uint64()
	if errors.Is(err, redis.Nil) {
		err = nil
	}
	return n, err
}
