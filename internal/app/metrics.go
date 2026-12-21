package app

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/controlplane"
)

// serveMetrics exposes Prometheus metrics on a separate listener so the
// endpoint can stay on an internal interface, optionally behind a token.
func serveMetrics(
	ctx context.Context,
	cfg *controlplane.Metrics,
	handler http.Handler,
	logger *slog.Logger,
) (func(), error) {
	token := ""
	if !cfg.Token.IsZero() {
		var err error
		if token, err = cfg.Token.Reveal(); err != nil {
			return nil, err
		}
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token != "" &&
			subtle.ConstantTimeCompare([]byte(r.Header.Get(protocol.HeaderAuthorization)), []byte(protocol.BearerPrefix+token)) != 1 {
			http.Error(w, protocol.CodeUnauthorized, http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	//nolint:contextcheck // metrics listener has no parent request context
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("metrics listener: %w", err)
	}
	server := &http.Server{
		Handler: mux, ReadHeaderTimeout: shortTimeout,
		ReadTimeout: shortTimeout, WriteTimeout: time.Minute, IdleTimeout: 2 * time.Minute,
	}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("metrics server stopped", "error", err)
		}
	}()
	return func() {
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), shortTimeout)
		defer cancel()
		if server.Shutdown(shutdown) != nil {
			_ = server.Close()
		}
	}, nil
}
