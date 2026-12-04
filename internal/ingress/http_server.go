package ingress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"os"

	"airlock/internal/broker"
)

// TLSFiles names the listener certificate, its key and the client CA.
type TLSFiles struct {
	CertFile, KeyFile, ClientCAFile string
}

// Listen serves until ctx ends, then shuts down gracefully. With
// AdminListen the data and management planes run on separate servers that
// start and stop together: if either fails, both shut down.
func (h HTTP) Listen(ctx context.Context, addr string) error {
	tlsConfig, err := h.tlsConfig()
	if err != nil {
		return err
	}
	if h.AdminListen == "" {
		return serve(ctx, newServer(addr, h.Handler(), tlsConfig))
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	servers := []*http.Server{
		newServer(addr, h.DataHandler(), tlsConfig),
		newServer(h.AdminListen, h.ManagementHandler(), tlsConfig),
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

func newServer(addr string, handler http.Handler, config *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         config,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       idleTimeout,
		WriteTimeout:      writeTimeout,
	}
}

// tlsConfig is shared by both listeners; nil means plaintext.
func (h HTTP) tlsConfig() (*tls.Config, error) {
	if h.TLS == nil {
		return nil, nil
	}
	// The certificate is re-read when its files change (cert-manager
	// rotation) without restarting the listener.
	pair, err := broker.LoadKeyPair(h.TLS.CertFile, h.TLS.KeyFile)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: pair.GetCertificate}
	if h.TLS.ClientCAFile != "" {
		pem, err := os.ReadFile(h.TLS.ClientCAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid client CA file")
		}
		// Certificates are optional so bearer clients still work; any
		// certificate presented must chain to the client CA.
		config.ClientCAs, config.ClientAuth = pool, tls.VerifyClientCertIfGiven
	}
	return config, nil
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
	var err error
	if server.TLSConfig != nil {
		err = server.ListenAndServeTLS("", "")
	} else {
		err = server.ListenAndServe()
	}
	if !stop() {
		<-done
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
