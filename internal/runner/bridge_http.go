package runner

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker/protocol"
)

// ServeHTTP handles MCP Streamable HTTP requests over the stdio stream.
func (b *StdioBridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.closeMu.RLock()
	if b.closed.Load() {
		b.closeMu.RUnlock()
		http.Error(w, "bridge closed", http.StatusServiceUnavailable)
		return
	}
	b.inFlight.Add(1)
	b.closeMu.RUnlock()
	defer b.inFlight.Done()
	if version := r.Header.Get("Mcp-Protocol-Version"); version == modernMCPVersion {
		b.serveModern(w, r, version)
		return
	}

	b.initMu.Lock()
	modern := b.modern
	b.initMu.Unlock()
	if modern {
		http.Error(w, "container is using stateless MCP", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodGet:
		b.serveStandalone(w, r)
		return
	case http.MethodPost:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, bridgeCallMax+1))
	if err != nil || len(body) > bridgeCallMax {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	var req rpcEnvelope
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json-rpc", http.StatusBadRequest)
		return
	}

	if len(req.ID) == 0 || string(req.ID) == "null" {
		b.initMu.Lock()
		defer b.initMu.Unlock()
		if b.modern {
			http.Error(w, "container is using stateless MCP", http.StatusBadRequest)
			return
		}
		if req.Method != "notifications/initialized" || !b.initDone {
			if err := b.writeLine(req); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}

	var out rpcEnvelope
	out.JSONRPC = "2.0"
	out.ID = req.ID

	if req.Method == "initialize" {
		res, rpcErr, err := b.ensureInitialized(r.Context(), req.Params)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		out.Result = res
		out.Error = rpcErr
		if r.Header.Get(protocol.HeaderMCPSessionID) == "" {
			w.Header().Set(protocol.HeaderMCPSessionID, randomHex(16))
		} else {
			w.Header().Set(protocol.HeaderMCPSessionID, r.Header.Get(protocol.HeaderMCPSessionID))
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(out)
		return
	}

	if _, rpcErr, err := b.ensureInitialized(r.Context(), nil); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	} else if len(rpcErr) > 0 {
		out.Error = rpcErr
		writeBridgeResponse(w, out)
		return
	}

	wantsSSE := strings.Contains(r.Header.Get(protocol.HeaderAccept), protocol.MediaTypeEventStream) && req.Method == "tools/call"
	if wantsSSE {
		flusher, ok := w.(http.Flusher)
		if ok {
			var headerSent bool
			resp, err := b.roundTrip(r.Context(), req.Method, req.Params, func(note []byte) {
				if !headerSent {
					w.Header().Set(protocol.HeaderContentType, protocol.MediaTypeEventStream)
					w.Header().Set("Cache-Control", "no-cache")
					w.WriteHeader(http.StatusOK)
					headerSent = true
				}
				_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", note)
				flusher.Flush()
			})
			if err != nil {
				if !headerSent {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				return
			}
			out.Result = resp.Result
			out.Error = resp.Error
			if headerSent {
				rawOut, _ := json.Marshal(out)
				_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", rawOut)
				flusher.Flush()
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(out)
			return
		}
	}

	resp, err := b.roundTrip(r.Context(), req.Method, req.Params, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	out.Result = resp.Result
	out.Error = resp.Error
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(out)
}

func (b *StdioBridge) serveStandalone(w http.ResponseWriter, r *http.Request) {
	if !strings.Contains(r.Header.Get(protocol.HeaderAccept), protocol.MediaTypeEventStream) {
		http.Error(w, "SSE stream requires Accept: text/event-stream", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	lid, lch := b.addStandaloneListener()
	defer b.removeListener(lid)
	w.Header().Set(protocol.HeaderContentType, protocol.MediaTypeEventStream)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-b.done:
			return
		case note := <-lch:
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", note)
			flusher.Flush()
		}
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ServeProcessBridge runs a child stdio command and exposes it over Streamable HTTP
// for `airlock stdio-bridge`.
func ServeProcessBridge(ctx context.Context, listen string, token string, cmdArgs []string, logger *slog.Logger) error {
	if len(cmdArgs) == 0 {
		return errors.New("stdio-bridge requires a target command after --")
	}
	if logger == nil {
		logger = slog.Default()
	}

	//nolint:gosec // G204: stdio-bridge explicitly runs the container's configured MCP command
	cmd := exec.CommandContext(context.WithoutCancel(ctx), cmdArgs[0], cmdArgs[1:]...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe: %w", err)
	}
	ring := NewStderrRing()
	cmd.Stderr = io.MultiWriter(ring, os.Stderr)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %q: %w", cmdArgs[0], err)
	}

	bridge := NewStdioBridge(stdin, stdout, ring)
	childDone := make(chan error, 1)
	go func() {
		childDone <- cmd.Wait()
	}()

	mux := http.NewServeMux()
	authWrap := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if token != "" && !bearerMatch(r.Header.Get(protocol.HeaderAuthorization), token) {
				http.Error(w, protocol.CodeUnauthorized, http.StatusUnauthorized)
				return
			}
			next(w, r)
		}
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		select {
		case <-bridge.Done():
			http.Error(w, "child exited", http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		select {
		case <-bridge.Done():
			http.Error(w, "child exited", http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
	mux.HandleFunc("/_diag/stderr", authWrap(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ring.Snapshot(0))
	}))
	mux.HandleFunc("/mcp", authWrap(bridge.ServeHTTP))

	srv := &http.Server{
		Addr:              listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("stdio-bridge listening", "addr", listen, "command", cmdArgs[0])
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	var runErr error
	childExited := false
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	case waitErr := <-childDone:
		childExited = true
		if waitErr != nil {
			runErr = fmt.Errorf("child process exited: %w", waitErr)
		}
	}

	shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_ = bridge.Close()
	_ = srv.Shutdown(shutCtx)
	if !childExited {
		_ = cmd.Process.Kill()
		if err := <-childDone; runErr == nil && ctx.Err() == nil {
			runErr = err
		}
	}
	return runErr
}

func bearerMatch(header, expected string) bool {
	if !strings.HasPrefix(header, protocol.BearerPrefix) {
		return false
	}
	got := header[len(protocol.BearerPrefix):]
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}
