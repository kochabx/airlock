package connector

import (
	"context"
	"errors"
	"time"

	"airlock/internal/broker"
	"golang.org/x/time/rate"
)

type Control struct {
	timeout  time.Duration
	attempts int
	slots    chan struct{}
	limiter  *rate.Limiter
}

func NewControl(timeout, retries, concurrency, perSecond int) *Control {
	if timeout == 0 {
		timeout = 30
	}
	if concurrency == 0 {
		concurrency = 4
	}
	if perSecond == 0 {
		perSecond = 10
	}
	return &Control{
		timeout:  time.Duration(timeout) * time.Second,
		attempts: retries + 1,
		slots:    make(chan struct{}, concurrency),
		limiter:  rate.NewLimiter(rate.Limit(perSecond), perSecond),
	}
}

func (c *Control) Run(ctx context.Context, call func(context.Context) (*broker.Result, error)) (*broker.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var err error
	for attempt := range c.attempts {
		if err := c.limiter.Wait(ctx); err != nil {
			return nil, err
		}
		var result *broker.Result
		result, err = call(ctx)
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

// retryable excludes failures that a repeat cannot fix, such as a paused tool.
func retryable(err error) bool {
	var rejection *broker.Rejection
	return !errors.As(err, &rejection) ||
		(rejection.Outcome != broker.OutcomeSchemaPaused && rejection.Outcome != broker.OutcomeCircuitOpen)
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
