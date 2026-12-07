package redisstore

import (
	"airlock/internal/broker"
	"context"
	"encoding/json/v2"
	"errors"

	"github.com/redis/go-redis/v9"
)

// Drift shares drift marks between replicas: each mark is a field of
// the hash <prefix>drift:upstream:<upstream>, and new marks are announced on the
// <prefix>drift channel so other replicas pause the server at once.
type Drift struct {
	Client *redis.Client
	Prefix string
}

func (r Drift) key(server string) string { return r.Prefix + "drift:upstream:" + server }
func (r Drift) channel() string          { return r.Prefix + "drift" }

func (r Drift) Report(ctx context.Context, mark broker.DriftMark) error {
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
	pipe.Publish(ctx, r.channel(), raw)
	_, err = pipe.Exec(ctx)
	return err
}

func (r Drift) Watch(ctx context.Context, f func(broker.DriftMark)) error {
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
			var mark broker.DriftMark
			if json.Unmarshal([]byte(msg.Payload), &mark) == nil {
				f(mark)
			}
		}
	}
}
