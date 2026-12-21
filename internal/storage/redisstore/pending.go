package redisstore

import (
	"context"
	"errors"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"slices"

	"github.com/redis/go-redis/v9"
)

// Pending relays the console's change signals (plans, grants, exports
// waiting for review) between replicas on the <prefix>pending channel. The
// payload is only the kind; nothing is stored.
type Pending struct {
	Client *redis.Client
	Prefix string
}

func (r Pending) channel() string { return r.Prefix + "pending" }

func (r Pending) Announce(ctx context.Context, kind controlplane.PendingKind) error {
	return r.Client.Publish(ctx, r.channel(), string(kind)).Err()
}

// Watch also reports every kind whenever the subscription is (re)made:
// signals published while it was down are lost, so listeners refetch all.
func (r Pending) Watch(ctx context.Context, f func(controlplane.PendingKind)) error {
	sub := r.Client.Subscribe(ctx, r.channel())
	defer sub.Close()
	if _, err := sub.Receive(ctx); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	all := func() {
		for _, k := range controlplane.PendingKinds {
			f(k)
		}
	}
	all()
	messages := sub.ChannelWithSubscriptions()
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-messages:
			if !ok {
				return errors.New("redis pending subscription closed")
			}
			switch msg := msg.(type) {
			case *redis.Subscription:
				all()
			case *redis.Message:
				if kind := controlplane.PendingKind(msg.Payload); slices.Contains(controlplane.PendingKinds, kind) {
					f(kind)
				}
			}
		}
	}
}
