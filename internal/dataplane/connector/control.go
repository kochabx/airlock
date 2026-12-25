package connector

import (
	"context"
	"errors"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"golang.org/x/time/rate"
)

// Control bounds one capability's downstream calls: a timeout, retries of
// transient failures, a concurrency limit and an optional rate.
type Control struct {
	timeout  time.Duration
	attempts int
	slots    chan struct{}
	limiter  *rate.Limiter // nil: no per-capability rate
}

// NewControl builds a control. Zero timeout and concurrency take the
// defaults (30 s, 4); perSecond 0 sets no rate, leaving quotas to the
// coarse and per-tool limiters.
func NewControl(timeout, retries, concurrency, perSecond int) *Control {
	if timeout == 0 {
		timeout = 30
	}
	if concurrency == 0 {
		concurrency = 4
	}
	c := &Control{
		timeout:  time.Duration(timeout) * time.Second,
		attempts: retries + 1,
		slots:    make(chan struct{}, concurrency),
	}
	if perSecond > 0 {
		c.limiter = rate.NewLimiter(rate.Limit(perSecond), perSecond)
	}
	return c
}

// Run calls call under the control. A failed attempt is retried only when
// a repeat could succeed; the concurrency slot is released while waiting
// out the backoff.
func (c *Control) Run(ctx context.Context, call func(context.Context) (*broker.Result, error)) (*broker.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var err error
	for attempt := range c.attempts {
		var result *broker.Result
		result, err = c.attempt(ctx, call)
		if err == nil {
			return result, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !retryable(err) {
			return nil, err
		}
		if attempt+1 < c.attempts {
			timer := time.NewTimer(backoffBase << attempt)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			}
		}
	}
	return nil, errors.Join(err, ctx.Err())
}

func (c *Control) attempt(ctx context.Context, call func(context.Context) (*broker.Result, error)) (*broker.Result, error) {
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if c.limiter != nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return nil, err
		}
	}
	return call(ctx)
}

// retryable reports whether a repeat could succeed: transport failures
// can, while a decision (rejected, paused, circuit open) or a tool that
// answered with an error cannot.
func retryable(err error) bool {
	rejection, ok := errors.AsType[*broker.Rejection](err)
	if !ok {
		return true
	}
	switch rejection.Outcome {
	case broker.OutcomeDownstreamError:
		return rejection.Err != nil // nil: the tool answered with an error
	case broker.OutcomeError:
		return true
	}
	return false
}

// Middleware runs the rest of the pipeline under the named capability's
// control and records how long the downstream took.
func ResilienceMiddleware(controls func(ctx context.Context, name string) *Control) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			control := controls(ctx, call.Binding.Name)
			if control == nil {
				return nil, broker.Reject(broker.OutcomeRejected, "tool is not exposed")
			}
			start := time.Now()
			result, err := control.Run(
				ctx,
				func(ctx context.Context) (*broker.Result, error) { return next(ctx, call) },
			)
			call.DownstreamMS = time.Since(start).Milliseconds()
			return result, err
		}
	}
}
