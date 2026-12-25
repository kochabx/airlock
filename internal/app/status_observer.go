package app

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
)

const (
	statusObserverIdleInterval   = 15 * time.Second
	statusObserverActiveInterval = 2 * time.Second
	statusObserverProbeInterval  = 15 * time.Second
)

type statusSnapshot struct {
	status  Status
	payload []byte
}

type statusObserver struct {
	latest   atomic.Pointer[statusSnapshot]
	mu       sync.Mutex
	subs     map[chan []byte]struct{}
	closed   bool
	wakeOnce sync.Once
	wake     chan struct{}
}

func (o *statusObserver) wakeChan() chan struct{} {
	o.wakeOnce.Do(func() {
		o.wake = make(chan struct{}, 1)
	})
	return o.wake
}

func (o *statusObserver) requestRefresh() {
	select {
	case o.wakeChan() <- struct{}{}:
	default:
	}
}

func (o *statusObserver) hasSubscribers() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.subs) > 0
}

func (o *statusObserver) subscribe() (<-chan []byte, func()) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		ch := make(chan []byte)
		close(ch)
		return ch, func() {}
	}
	if o.subs == nil {
		o.subs = make(map[chan []byte]struct{})
	}
	ch := make(chan []byte, 1)
	wasEmpty := len(o.subs) == 0
	o.subs[ch] = struct{}{}
	if wasEmpty {
		o.requestRefresh()
	}
	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			o.mu.Lock()
			delete(o.subs, ch)
			o.mu.Unlock()
		})
	}
	return ch, unsubscribe
}

func (o *statusObserver) publish(st Status) []byte {
	payload, err := json.Marshal(st)
	if err != nil {
		return nil
	}
	prev := o.latest.Load()
	next := &statusSnapshot{status: st, payload: payload}
	o.latest.Store(next)
	if prev != nil && bytes.Equal(prev.payload, payload) {
		return payload
	}
	o.mu.Lock()
	for ch := range o.subs {
		select {
		case ch <- payload:
		default:
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- payload:
			default:
			}
		}
	}
	o.mu.Unlock()
	return payload
}

func (o *statusObserver) close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return
	}
	o.closed = true
	for ch := range o.subs {
		close(ch)
		delete(o.subs, ch)
	}
}

func (gw *Gateway) runStatusObserver(ctx context.Context) {
	defer gw.statusObs.close()

	refresh := func(maxAge time.Duration) {
		if ctx.Err() != nil {
			return
		}
		gw.statusObs.publish(gw.CachedStatus(ctx, maxAge))
	}

	refresh(statusObserverProbeInterval)

	var listener *controlplane.PendingListener
	var ready, shutdown <-chan struct{}
	if gw.events.hub != nil {
		listener = gw.events.hub.Listen()
		defer listener.Close()
		ready, shutdown = listener.Ready(), gw.events.hub.Done()
	}

	wake := gw.statusObs.wakeChan()
	nextInterval := func() time.Duration {
		if gw.statusObs.hasSubscribers() {
			return statusObserverActiveInterval
		}
		return statusObserverIdleInterval
	}
	timer := time.NewTimer(nextInterval())
	defer timer.Stop()

	resetTimer := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(nextInterval())
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-shutdown:
			return
		case <-ready:
			if slices.Contains(listener.Take(), controlplane.PendingSync) {
				refresh(-1)
				resetTimer()
			}
		case <-wake:
			refresh(statusObserverProbeInterval)
			resetTimer()
		case <-timer.C:
			refresh(statusObserverProbeInterval)
			timer.Reset(nextInterval())
		}
	}
}
