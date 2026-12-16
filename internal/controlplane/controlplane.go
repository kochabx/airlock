// Package controlplane loads and validates configuration, holds the versioned
// snapshot the data plane reads, swaps it atomically on sync, and serves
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
	// Prepare readies everything else the snapshot needs (policy for its
	// tools) without activating it, and returns the step that activates it
	// at swap time. Activation cannot fail.
	Prepare []func(ctx context.Context, next *Snapshot[T]) (activate func(), err error)
	// OnSwap runs after a new snapshot is installed (ingress sync). It
	// cannot fail: everything fallible happens in Build and Prepare.
	OnSwap []func(ctx context.Context, s *Snapshot[T])
	// OnDiscard releases a built snapshot that never went live (Prepare
	// failed), so its new connectors are stopped.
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

// Sync builds, prepares and then installs a new snapshot. Every fallible
// step runs before the swap, so a failed sync never touches the live
// snapshot or what serves it.
func (p *Plane[T]) Sync(ctx context.Context) (*Snapshot[T], error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Build == nil {
		return nil, errors.New("sync is not configured")
	}
	next, err := p.Build(ctx)
	if err != nil {
		p.Logger.Warn("configuration sync rejected; keeping current snapshot", "error", err)
		return nil, err
	}
	activations := make([]func(), 0, len(p.Prepare))
	for _, prepare := range p.Prepare {
		activate, err := prepare(ctx, next)
		if err != nil {
			if p.OnDiscard != nil {
				p.OnDiscard(next)
			}
			p.Logger.Warn("configuration sync rejected; keeping current snapshot", "error", err)
			return nil, err
		}
		if activate != nil {
			activations = append(activations, activate)
		}
	}
	if err := ctx.Err(); err != nil {
		if p.OnDiscard != nil {
			p.OnDiscard(next)
		}
		return nil, err
	}
	previous := p.current.Swap(next)
	for _, activate := range activations {
		activate()
	}
	for _, hook := range p.OnSwap {
		hook(ctx, next)
	}
	p.Logger.Info("configuration synced", "version", next.Version, "previous", previous.Version)
	return next, nil
}

// WatchSignals requests sync on SIGHUP until ctx ends.
func (p *Plane[T]) WatchSignals(ctx context.Context, request func()) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP)
	defer signal.Stop(signals)
	for {
		select {
		case <-ctx.Done():
			return
		case <-signals:
			request()
		}
	}
}

// fileStamp identifies one version of a watched file: an edit within the
// file system's timestamp granularity still changes the size.
type fileStamp struct {
	mod  time.Time
	size int64
}

// WatchFiles requests sync when any watched file's modification time or size
// changes. files is asked again on every poll, so files a new
// configuration adds (or drops) are followed.
func (p *Plane[T]) WatchFiles(ctx context.Context, files func() []string, interval time.Duration, request func()) {
	if interval <= 0 || files == nil {
		return
	}
	stamp := func() map[string]fileStamp {
		out := map[string]fileStamp{}
		for _, f := range files() {
			if info, err := os.Stat(f); err == nil {
				out[f] = fileStamp{mod: info.ModTime(), size: info.Size()}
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
			for f, s := range now {
				if prev, ok := last[f]; !ok || !prev.mod.Equal(s.mod) || prev.size != s.size {
					changed = true
				}
			}
			if !changed {
				continue
			}
			last = now
			request()
		}
	}
}
