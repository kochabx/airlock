package httpserver

import (
	"context"
	"errors"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// IdPCache holds one IdP document. While a refresh runs, callers with a
// usable snapshot continue immediately and other callers can cancel their wait.
type IdPCache[T any] struct {
	mu              sync.Mutex
	value           T
	fetched, failed time.Time
	flight          singleflight.Group
}

func (c *IdPCache[T]) Get(
	ctx, lifetime context.Context, freshFor, minRefresh time.Duration,
	usable func(T) bool, fetch func(context.Context) (T, error),
) (T, error) {
	c.mu.Lock()
	value, fetched, failed := c.value, c.fetched, c.failed
	c.mu.Unlock()
	have := !fetched.IsZero() && usable(value)
	age := time.Since(fetched)
	if have && age < freshFor || age < minRefresh {
		return value, nil
	}
	if time.Since(failed) < IdPRetryBackoff {
		if have {
			return value, nil
		}
		var empty T
		return empty, errors.New("identity provider temporarily unavailable")
	}
	result := c.flight.DoChan("refresh", func() (any, error) {
		c.mu.Lock()
		current, changed := c.value, c.fetched.After(fetched)
		c.mu.Unlock()
		if changed {
			return current, nil
		}
		parent := lifetime
		if parent == nil {
			parent = context.WithoutCancel(ctx)
		}
		fetchCtx, cancel := context.WithTimeout(parent, IdPFetchTimeout)
		defer cancel()
		next, err := fetch(fetchCtx)
		c.mu.Lock()
		defer c.mu.Unlock()
		if err != nil {
			c.failed = time.Now()
			return nil, err
		}
		c.value, c.fetched, c.failed = next, time.Now(), time.Time{}
		return next, nil
	})
	if have {
		return value, nil
	}
	var empty T
	select {
	case <-ctx.Done():
		return empty, ctx.Err()
	case res := <-result:
		if res.Err != nil {
			return empty, res.Err
		}
		return res.Val.(T), nil
	}
}
