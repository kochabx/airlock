package connector

import (
	"errors"
	"sync"
	"time"
)

// BreakerSettings tunes a backend's circuit breaker. Zero values use the
// defaults; FailureThreshold < 0 disables the breaker.
type BreakerSettings struct {
	FailureThreshold int // consecutive failures that open the circuit (default 5)
	OpenSeconds      int // how long the circuit stays open (default 30)
	HalfOpenMaxCalls int // trial calls allowed while half-open (default 1)
}

// ErrCircuitOpen is returned without contacting the downstream.
var ErrCircuitOpen = errors.New("downstream circuit is open")

type BreakerState string

const (
	Closed   BreakerState = "closed"
	Open     BreakerState = "open"
	HalfOpen BreakerState = "half_open"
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
	// OnChange observes state transitions (metrics, logs).
	OnChange func(from, to BreakerState)
}

func NewBreaker(s BreakerSettings) *Breaker {
	if s.FailureThreshold < 0 {
		return nil
	}
	b := &Breaker{
		threshold: s.FailureThreshold,
		open:      time.Duration(s.OpenSeconds) * time.Second,
		trials:    s.HalfOpenMaxCalls,
		state:     Closed,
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

func (b *Breaker) set(to BreakerState) {
	from := b.state
	b.state = to
	if from != to && b.OnChange != nil {
		b.OnChange(from, to)
	}
}

// Allow admits a call or fails fast. Every admitted call must be followed
// by exactly one Done.
func (b *Breaker) Allow() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == Open {
		if time.Since(b.openedAt) < b.open {
			return ErrCircuitOpen
		}
		b.set(HalfOpen)
		b.inFlight = 0
	}
	if b.state == HalfOpen {
		if b.inFlight >= b.trials {
			return ErrCircuitOpen
		}
		b.inFlight++
	}
	return nil
}

// Done records an admitted call's result. failed must be true only for
// transport failures, timeouts and server errors.
func (b *Breaker) Done(failed bool) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case HalfOpen:
		b.inFlight--
		if failed {
			b.openedAt = time.Now()
			b.set(Open)
			return
		}
		b.failures = 0
		b.set(Closed)
	case Closed:
		if !failed {
			b.failures = 0
			return
		}
		if b.failures++; b.failures >= b.threshold {
			b.openedAt = time.Now()
			b.set(Open)
		}
	}
}

func (b *Breaker) State() BreakerState {
	if b == nil {
		return Closed
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == Open && time.Since(b.openedAt) >= b.open {
		return HalfOpen
	}
	return b.state
}
