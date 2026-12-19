// Package controlplane loads and validates configuration, holds the versioned
// snapshot the data plane reads, swaps it atomically on sync, and serves
// the admin API.
package controlplane

import (
	"context"
	"errors"
	"log/slog"
	"maps"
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
	current           atomic.Pointer[Snapshot[T]]
	fileReads         atomic.Pointer[map[string]fileRead]
	fileWatchWake     chan struct{}
	appliedFileHashes atomic.Pointer[map[string]string]
	OnAttempt         func(context.Context, Attempt[T])
	// Build compiles the next snapshot from configuration. It must not
	// change anything if it returns an error.
	Build func(ctx context.Context) (*Snapshot[T], error)
	// Prepare readies supplemental services without activating them, and returns the step that activates it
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
	p := &Plane[T]{Logger: slog.New(slog.DiscardHandler), fileWatchWake: make(chan struct{}, 1)}
	p.current.Store(initial)
	return p
}

// Current returns the active snapshot; data-plane middlewares call it per request.
func (p *Plane[T]) Current() *Snapshot[T] { return p.current.Load() }

// RememberFileReads seeds the watch baseline with bytes used by cold startup.
func (p *Plane[T]) RememberFileReads(ctx context.Context) {
	hashes := copyFileHashes(ctx)
	p.appliedFileHashes.Store(&hashes)
}

// WithCurrent serializes listener initialization with snapshot publication.
func (p *Plane[T]) WithCurrent(initialize func(*Snapshot[T]) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return initialize(p.Current())
}

// Sync builds, prepares and then installs a new snapshot. Every fallible
// step runs before the swap, so a failed sync never touches the live
// snapshot or what serves it.
func (p *Plane[T]) Sync(ctx context.Context) (installed *Snapshot[T], syncErr error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	previous := p.Current()
	cache := map[string]fileRead{}
	if files := p.fileReads.Swap(nil); files != nil {
		// A file-triggered build consumes the exact bytes used for detection.
		if SyncSource(ctx) == "file" {
			cache = maps.Clone(*files)
		}
	}
	ctx = context.WithValue(ctx, reloadFilesKey{}, &reloadFiles{cached: cache, used: map[string]string{}})
	attempt := Attempt[T]{Previous: previous, Source: SyncSource(ctx)}
	ctx = context.WithValue(ctx, attemptKey{}, &attempt.Details)
	defer func() {
		attempt.Next, attempt.Err, attempt.FileHashes = installed, syncErr, copyFileHashes(ctx)
		if p.OnAttempt != nil {
			p.OnAttempt(ctx, attempt)
		}
	}()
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
	p.RememberFileReads(ctx)
	p.current.Store(next)
	select {
	case p.fileWatchWake <- struct{}{}:
	default:
	}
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
