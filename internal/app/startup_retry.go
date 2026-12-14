package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"
)

const dependencyStartupBudget = 45 * time.Second

// retryStartup waits for transient failures while each attempt keeps its own
// deadline. The caller's context also bounds the wait and all attempts.
func retryStartup(ctx context.Context, retryable func(error) bool, attempt func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, dependencyStartupBudget)
	defer cancel()
	delay := time.Second
	for {
		try, cancel := context.WithTimeout(ctx, startupTimeout)
		err := attempt(try)
		cancel()
		if err == nil || !retryable(err) || ctx.Err() != nil {
			return err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(err, ctx.Err())
		case <-timer.C:
		}
		delay = min(delay*2, 5*time.Second)
	}
}

func transientStartupNetwork(err error) bool {
	var networkErr net.Error
	return errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
		(errors.As(err, &networkErr) && networkErr.Timeout())
}

func transientRunnerStartup(err error) bool {
	if transientStartupNetwork(err) {
		return true
	}
	var status interface{ HTTPStatus() int }
	if errors.As(err, &status) {
		switch status.HTTPStatus() {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return true
		}
	}
	if err == nil {
		return false
	}
	// The MCP SDK wraps transient HTTP responses with the status text,
	// but does not expose their numeric status on the returned error.
	message := err.Error()
	return strings.Contains(message, "rejected by transport:") &&
		(strings.HasSuffix(message, ": Bad Gateway") ||
			strings.HasSuffix(message, ": Service Unavailable") ||
			strings.HasSuffix(message, ": Gateway Timeout"))
}
