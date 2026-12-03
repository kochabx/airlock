// Package controlplane loads and validates configuration, holds the versioned
// snapshot the data plane reads, swaps it atomically on reload, and serves
// the admin API.
package controlplane

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Snapshot is one immutable generation of compiled configuration.
type Snapshot[T any] struct {
	Value   T
	Version string
	Loaded  time.Time
}

// Plane serves the current snapshot to the data plane without locks.
type Plane[T any] struct {
	current atomic.Pointer[Snapshot[T]]
	// Build compiles the next snapshot from configuration. It must not
	// change anything if it returns an error.
	Build func(ctx context.Context) (*Snapshot[T], error)
	// OnSwap runs after a new snapshot is installed (policy, ingress sync).
	OnSwap []func(ctx context.Context, s *Snapshot[T]) error
	// OnDiscard releases a built snapshot that never went live (a hook
	// failed and the previous snapshot was restored).
	OnDiscard func(s *Snapshot[T])
	Logger    *slog.Logger
	mu        sync.Mutex
}

func New[T any](initial *Snapshot[T]) *Plane[T] {
	p := &Plane[T]{Logger: slog.New(slog.DiscardHandler)}
	p.current.Store(initial)
	return p
}

// Current returns the active snapshot; data-plane middlewares call it per request.
func (p *Plane[T]) Current() *Snapshot[T] { return p.current.Load() }

// Reload builds and installs a new snapshot. A failed build keeps the old one.
func (p *Plane[T]) Reload(ctx context.Context) (*Snapshot[T], error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Build == nil {
		return nil, errors.New("reload is not configured")
	}
	next, err := p.Build(ctx)
	if err != nil {
		p.Logger.Warn("configuration reload rejected; keeping current snapshot", "error", err)
		return nil, err
	}
	previous := p.current.Swap(next)
	for _, hook := range p.OnSwap {
		if err := hook(ctx, next); err != nil {
			p.current.Store(previous)
			if p.OnDiscard != nil {
				p.OnDiscard(next)
			}
			p.Logger.Warn("configuration reload rolled back", "error", err)
			return nil, err
		}
	}
	p.Logger.Info("configuration reloaded", "version", next.Version, "previous", previous.Version)
	return next, nil
}

// WatchSignals reloads on SIGHUP until ctx ends.
func (p *Plane[T]) WatchSignals(ctx context.Context) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP)
	defer signal.Stop(signals)
	for {
		select {
		case <-ctx.Done():
			return
		case <-signals:
			_, _ = p.Reload(ctx)
		}
	}
}

// WatchFiles reloads when any file's modification time changes.
func (p *Plane[T]) WatchFiles(ctx context.Context, files []string, interval time.Duration) {
	if interval <= 0 || len(files) == 0 {
		return
	}
	stamp := func() map[string]time.Time {
		out := map[string]time.Time{}
		for _, f := range files {
			if info, err := os.Stat(f); err == nil {
				out[f] = info.ModTime()
			}
		}
		return out
	}
	last := stamp()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := stamp()
			changed := len(now) != len(last)
			for f, t := range now {
				if !last[f].Equal(t) {
					changed = true
				}
			}
			if changed {
				last = now
				_, _ = p.Reload(ctx)
			}
		}
	}
}
