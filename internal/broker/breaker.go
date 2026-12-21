package broker

import (
	"errors"
	"sync"
	"time"
)

// BreakerSettings tunes a backend's circuit breaker. Zero values use the
// defaults; FailureThreshold < 0 disables the breaker.
type BreakerSettings struct {
	FailureThreshold int `json:"failureThreshold" validate:"min=-1,max=1000"` // consecutive failures that open the circuit (default 5)
	OpenSeconds      int `json:"openSeconds" validate:"min=0,max=3600"`       // how long the circuit stays open (default 30)
	HalfOpenMaxCalls int `json:"halfOpenMaxCalls" validate:"min=0,max=100"`   // trial calls allowed while half-open (default 1)
}

// ErrCircuitOpen is returned without contacting the downstream.
var ErrCircuitOpen = errors.New("downstream circuit is open")

type BreakerState string

const (
	CircuitClosed   BreakerState = "closed"
	CircuitOpen     BreakerState = "open"
	CircuitHalfOpen BreakerState = "half_open"
)

// Breaker is a closed / open / half-open circuit breaker. Only transport
// failures, timeouts and server errors count; a downstream that answers a
// call with an error is healthy.
type Breaker struct {
	threshold int
	open      time.Duration
	trials    int

	mu       sync.Mutex
	state    BreakerState
	failures int
	openedAt time.Time
	inFlight int
	// generation changes on every transition, so a call admitted under an
	// earlier state cannot decide a later half-open trial.
	generation uint64
	// OnChange observes state transitions (metrics, logs). It is called
	// without the breaker's lock held.
	OnChange func(from, to BreakerState)
}

// BreakerTicket is an admitted call's claim; it is handed back to Done.
type BreakerTicket struct {
	generation uint64
	trial      bool
}

// CallHealth is what an admitted call says about the downstream.
type CallHealth int

const (
	// CallHealthy: the downstream answered (possibly with a tool error).
	CallHealthy CallHealth = iota
	// CallFailed: a transport failure, timeout or server error.
	CallFailed
	// CallNeutral: the call says nothing about the downstream (the caller gave
	// up, a local queue timed out, a pinned schema drifted).
	CallNeutral
)

func NewBreaker(s BreakerSettings) *Breaker {
	if s.FailureThreshold < 0 {
		return nil
	}
	b := &Breaker{
		threshold: s.FailureThreshold,
		open:      time.Duration(s.OpenSeconds) * time.Second,
		trials:    s.HalfOpenMaxCalls,
		state:     CircuitClosed,
	}
	if b.threshold == 0 {
		b.threshold = 5
	}
	if b.open == 0 {
		b.open = 30 * time.Second
	}
	if b.trials == 0 {
		b.trials = 1
	}
	return b
}

// set changes state under b.mu and returns the observer call to run once
// the lock is released.
func (b *Breaker) set(to BreakerState) func() {
	from := b.state
	if from == to {
		return func() {}
	}
	b.state = to
	b.generation++
	b.inFlight = 0
	if b.OnChange == nil {
		return func() {}
	}
	onChange := b.OnChange
	return func() { onChange(from, to) }
}

// Allow admits a call or fails fast. Every admitted call must be followed
// by exactly one Done with the returned ticket.
func (b *Breaker) Allow() (BreakerTicket, error) {
	if b == nil {
		return BreakerTicket{}, nil
	}
	b.mu.Lock()
	notify := func() {}
	if b.state == CircuitOpen {
		if time.Since(b.openedAt) < b.open {
			b.mu.Unlock()
			return BreakerTicket{}, ErrCircuitOpen
		}
		notify = b.set(CircuitHalfOpen)
	}
	ticket := BreakerTicket{generation: b.generation}
	if b.state == CircuitHalfOpen {
		if b.inFlight >= b.trials {
			b.mu.Unlock()
			notify()
			return BreakerTicket{}, ErrCircuitOpen
		}
		b.inFlight++
		ticket.trial = true
	}
	b.mu.Unlock()
	notify()
	return ticket, nil
}

// Done records an admitted call's outcome.
func (b *Breaker) Done(t BreakerTicket, outcome CallHealth) {
	if b == nil {
		return
	}
	b.mu.Lock()
	notify := b.done(t, outcome)
	b.mu.Unlock()
	notify()
}

func (b *Breaker) done(t BreakerTicket, outcome CallHealth) func() {
	if t.generation != b.generation {
		return func() {} // admitted under an earlier state
	}
	switch b.state {
	case CircuitHalfOpen:
		if !t.trial {
			return func() {}
		}
		b.inFlight--
		switch outcome {
		case CallFailed:
			b.openedAt = time.Now()
			return b.set(CircuitOpen)
		case CallHealthy:
			b.failures = 0
			return b.set(CircuitClosed)
		case CallNeutral:
			return func() {}
		}
	case CircuitClosed:
		switch outcome {
		case CallHealthy:
			b.failures = 0
		case CallFailed:
			if b.failures++; b.failures >= b.threshold {
				b.openedAt = time.Now()
				return b.set(CircuitOpen)
			}
		case CallNeutral:
		}
	case CircuitOpen:
	}
	return func() {}
}

func (b *Breaker) State() BreakerState {
	if b == nil {
		return CircuitClosed
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == CircuitOpen && time.Since(b.openedAt) >= b.open {
		return CircuitHalfOpen
	}
	return b.state
}
