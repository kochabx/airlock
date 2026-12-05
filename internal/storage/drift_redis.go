package storage

import (
	"context"
	"encoding/json/v2"
	"errors"

	"airlock/internal/connector"
	"github.com/redis/go-redis/v9"
)

// RedisDrift shares drift marks between replicas: each mark is a field of
// the hash <prefix>drift:upstream:<upstream>, and new marks are announced on the
// <prefix>drift channel so other replicas pause the server at once.
type RedisDrift struct {
	Client *redis.Client
	Prefix string
}

func (r RedisDrift) key(server string) string { return r.Prefix + "drift:upstream:" + server }
func (r RedisDrift) channel() string          { return r.Prefix + "drift" }

func (r RedisDrift) Report(ctx context.Context, mark connector.DriftMark) error {
	raw, err := json.Marshal(mark)
	if err != nil {
		return err
	}
	pipe := r.Client.TxPipeline()
	pipe.HSet(ctx, r.key(mark.Upstream), mark.Tool, raw)
	pipe.Publish(ctx, r.channel(), raw)
	_, err = pipe.Exec(ctx)
	return err
}

func (r RedisDrift) Marks(ctx context.Context, server string) ([]connector.DriftMark, error) {
	values, err := r.Client.HGetAll(ctx, r.key(server)).Result()
	if err != nil {
		return nil, err
	}
	var out []connector.DriftMark
	for _, raw := range values {
		var mark connector.DriftMark
		if err := json.Unmarshal([]byte(raw), &mark); err != nil {
			return nil, err
		}
		out = append(out, mark)
	}
	return out, nil
}

func (r RedisDrift) Clear(ctx context.Context, server string) error {
	return r.Client.Del(ctx, r.key(server)).Err()
}

func (r RedisDrift) Watch(ctx context.Context, f func(connector.DriftMark)) error {
	sub := r.Client.Subscribe(ctx, r.channel())
	defer sub.Close()
	if _, err := sub.Receive(ctx); err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil
		}
		return err
	}
	messages := sub.Channel()
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-messages:
			if !ok {
				return nil
			}
			var mark connector.DriftMark
			if json.Unmarshal([]byte(msg.Payload), &mark) == nil {
				f(mark)
			}
		}
	}
}
