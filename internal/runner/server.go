package runner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/netguard"
)

// ServerConfig configures the airlock runner HTTP server.
type ServerConfig struct {
	Listen  string
	Token   string
	TLSCert string
	TLSKey  string
	TLSCA   string
	Logger  *slog.Logger
}

// Server exposes a Driver over HTTP/HTTPS for one or more Airlock gateways.
type Server struct {
	driver Driver
	token  string
	logger *slog.Logger

	reconcileMu sync.Mutex
	lastRev     int64
}

// NewServer wraps a Driver with the runner HTTP control + data plane.
func NewServer(driver Driver, token string, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		driver: driver,
		token:  token,
		logger: logger,
	}
}

// Handler returns the HTTP handler for the runner server.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /v1/capabilities", s.auth(s.capabilities))
	mux.HandleFunc("POST /v1/resolve-image", s.auth(s.resolveImage))
	mux.HandleFunc("PUT /v1/reconcile", s.auth(s.reconcile))
	mux.HandleFunc("GET /v1/status", s.auth(s.status))
	mux.HandleFunc("GET /v1/logs/{name}", s.auth(s.logs))
	mux.HandleFunc("/mcp/{name}", s.auth(s.mcpProxy))
	return mux
}

// Serve runs the runner HTTP(S) server until ctx is canceled.
func Serve(ctx context.Context, cfg ServerConfig, driver Driver) error {
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return fmt.Errorf("invalid runner listen address: %w", err)
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") || (cfg.TLSCA != "" && cfg.TLSCert == "") {
		return errors.New("runner TLS requires both a certificate and a private key")
	}
	if strings.TrimSpace(cfg.Token) == "" && cfg.TLSCA == "" && !netguard.IsLoopbackHost(host) {
		return errors.New("runner on a non-loopback address requires a token or mTLS")
	}
	s := NewServer(driver, cfg.Token, cfg.Logger)
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if cfg.TLSCA != "" {
			caBytes, err := os.ReadFile(cfg.TLSCA)
			if err != nil {
				return fmt.Errorf("read runner tls ca: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caBytes) {
				return errors.New("invalid runner tls ca")
			}
			tlsCfg.ClientCAs = pool
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		}
		srv.TLSConfig = tlsCfg
	}

	errCh := make(chan error, 1)
	go func() {
		s.logger.Info("airlock runner listening", "addr", cfg.Listen, "driver", driver.Name())
		var err error
		if srv.TLSConfig != nil {
			err = srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			err = srv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	_ = driver.Close()
	return runErr
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" && !bearerMatch(r.Header.Get("Authorization"), s.token) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	if err := s.driver.Check(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) capabilities(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.driver.Capabilities(r.Context()))
}

func (s *Server) resolveImage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Image string `json:"image"`
	}
	if err := json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 1<<20), &req, json.RejectUnknownMembers(true)); err != nil || strings.TrimSpace(req.Image) == "" {
		http.Error(w, "image is required", http.StatusBadRequest)
		return
	}
	meta, err := s.driver.ResolveImage(r.Context(), req.Image)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) reconcile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Revision  int64                         `json:"revision"`
		Workloads []controlplane.RunnerWorkload `json:"workloads"`
	}
	if err := json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 8<<20), &req, json.RejectUnknownMembers(true)); err != nil {
		http.Error(w, "invalid reconcile payload", http.StatusBadRequest)
		return
	}
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()
	if req.Revision > 0 && req.Revision < s.lastRev {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ignored_stale"})
		return
	}
	if err := s.driver.Reconcile(r.Context(), req.Workloads); err != nil {
		s.logger.Warn("runner reconcile failed", "revision", req.Revision, "error", err)
		http.Error(w, "reconcile failed", http.StatusBadRequest)
		return
	}
	if req.Revision > s.lastRev {
		s.lastRev = req.Revision
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.driver.Status(r.Context()))
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	sinceSeq, _ := strconv.ParseUint(r.URL.Query().Get("sinceSeq"), 10, 64)
	logs, err := s.driver.Logs(r.Context(), name, sinceSeq)
	if err != nil {
		if errors.Is(err, controlplane.ErrUpstreamNotFound) {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) mcpProxy(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	h, err := s.driver.Handler(r.Context(), name)
	if err != nil {
		if errors.Is(err, controlplane.ErrUpstreamNotFound) {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	h.ServeHTTP(w, r)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, v)
}
