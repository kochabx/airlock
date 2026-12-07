package ingress

import (
	"context"
	"errors"
	"net/http"
)

// Listen serves plaintext HTTP until ctx ends, then shuts down gracefully;
// HTTPS is a reverse proxy's job (Caddy, an Ingress). With
// AdminListen the data and management planes run on separate servers that
// start and stop together: if either fails, both shut down.
func (h HTTP) Listen(ctx context.Context, addr string) error {
	if h.AdminListen == "" {
		return serve(ctx, h.endStreamsOnShutdown(newServer(addr, h.Handler())))
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	servers := []*http.Server{
		newServer(addr, h.DataHandler()),
		h.endStreamsOnShutdown(newServer(h.AdminListen, h.ManagementHandler())),
	}
	errs := make(chan error, len(servers))
	for _, server := range servers {
		go func() {
			err := serve(ctx, server)
			cancel()
			errs <- err
		}()
	}
	var all []error
	for range servers {
		all = append(all, <-errs)
	}
	return errors.Join(all...)
}

// endStreamsOnShutdown ends the console's event streams when server starts
// shutting down; they never go idle, so Shutdown would otherwise wait out
// its whole grace period and then cut them.
func (h *HTTP) endStreamsOnShutdown(server *http.Server) *http.Server {
	if h.Pending != nil {
		server.RegisterOnShutdown(h.Pending.Shutdown)
	}
	return server
}

func newServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       idleTimeout,
		WriteTimeout:      writeTimeout,
	}
}

// serve runs one server until ctx ends, then shuts it down gracefully.
func serve(ctx context.Context, server *http.Server) error {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		shutdown, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
	})
	err := server.ListenAndServe()
	if !stop() {
		<-done
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
