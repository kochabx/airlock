package controlplane

import (
	"context"
	"sync"
)

// PendingKind names one queue of work waiting for a reviewer. A change
// signal carries only the kind: listeners refetch through the regular,
// authorized list routes, so a signal never leaks what changed.
type PendingKind string

const (
	PendingPlans        PendingKind = "plans"
	PendingGrants       PendingKind = "grants"
	PendingCapabilities PendingKind = "capabilities"
	PendingUpstreams    PendingKind = "upstreams"
	PendingGovernance   PendingKind = "governance"
	PendingSync         PendingKind = "sync"
)

// PendingKinds lists every kind, in the order listeners report them.
var PendingKinds = []PendingKind{PendingPlans, PendingGrants, PendingCapabilities, PendingUpstreams, PendingGovernance, PendingSync}

// Configuration sources, sync triggers, and overlay/revision domain keys.
const (
	SourceFile             = "file"
	SourceDB               = "db"
	SourceYAML             = "yaml"
	SyncSourceSignal       = "signal"
	SyncSourcePolicyBundle = "policy-bundle"
	SyncSourceAdmin        = "admin"

	DomainUpstreams    = string(PendingUpstreams)
	DomainCapabilities = string(PendingCapabilities)
	DomainGovernance   = string(PendingGovernance)
	DomainRoles      = "roles"
)

// PendingRelay carries change signals between replicas.
type PendingRelay interface {
	// Announce tells every replica (this one included) that kind changed.
	Announce(ctx context.Context, kind PendingKind) error
	// Watch calls f for every signal any replica announces until ctx ends.
	Watch(ctx context.Context, f func(PendingKind)) error
}

// PendingHub fans change signals out to this process's listeners (the
// console's event streams). Signals coalesce per listener: a listener that
// is busy sees each changed kind once, never a backlog.
type PendingHub struct {
	mu        sync.Mutex
	listeners map[*PendingListener]struct{}
	done      chan struct{}
	closed    bool
}

// Done is closed once Shutdown is called: listeners stop streaming so the
// server's graceful shutdown need not wait out connections that never idle.
func (h *PendingHub) Done() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.doneLocked()
}

func (h *PendingHub) doneLocked() chan struct{} {
	if h.done == nil {
		h.done = make(chan struct{})
	}
	return h.done
}

// Shutdown ends every stream fed by the hub; it is safe to call repeatedly.
func (h *PendingHub) Shutdown() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.closed {
		h.closed = true
		close(h.doneLocked())
	}
}

// PendingListener receives a hub's signals.
type PendingListener struct {
	hub     *PendingHub
	mu      sync.Mutex
	changed map[PendingKind]struct{}
	ready   chan struct{}
}

// Publish marks kind changed for every listener.
func (h *PendingHub) Publish(kind PendingKind) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for l := range h.listeners {
		l.mark(kind)
	}
}

// Listen registers a listener; Close unregisters it.
func (h *PendingHub) Listen() *PendingListener {
	l := &PendingListener{hub: h, changed: map[PendingKind]struct{}{}, ready: make(chan struct{}, 1)}
	h.mu.Lock()
	if h.listeners == nil {
		h.listeners = map[*PendingListener]struct{}{}
	}
	h.listeners[l] = struct{}{}
	h.mu.Unlock()
	return l
}

func (l *PendingListener) mark(kind PendingKind) {
	l.mu.Lock()
	l.changed[kind] = struct{}{}
	l.mu.Unlock()
	select {
	case l.ready <- struct{}{}:
	default:
	}
}

// Ready is signalled when Take has something to return.
func (l *PendingListener) Ready() <-chan struct{} { return l.ready }

// Take returns and clears the kinds changed since the last call, in
// PendingKinds order.
func (l *PendingListener) Take() []PendingKind {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []PendingKind
	for _, k := range PendingKinds {
		if _, ok := l.changed[k]; ok {
			out = append(out, k)
		}
	}
	clear(l.changed)
	return out
}

// Close unregisters the listener.
func (l *PendingListener) Close() {
	l.hub.mu.Lock()
	delete(l.hub.listeners, l)
	l.hub.mu.Unlock()
}
