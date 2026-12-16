// Package runner implements the decoupled MCP container execution plane
// (airlock runner and airlock stdio-bridge) for Docker/Podman and Kubernetes.
package runner

import (
	"bufio"
	"bytes"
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
	"sync"
	"sync/atomic"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"golang.org/x/time/rate"
)

const (
	stderrRingLines = 100
	stderrMaxLine   = 4096
	stderrRate      = 20
	stderrBurst     = 50
	bridgeCallMax   = 4 << 20 // 4 MiB max single JSON-RPC request
	initTimeout     = 30 * time.Second
)

// StderrRing is a bounded, rate-limited ring buffer of raw container/process
// stderr lines with monotonic sequence numbers.
type StderrRing struct {
	mu        sync.Mutex
	lines     [stderrRingLines]broker.RunnerLogLine
	head      int
	count     int
	seq       uint64
	dropped   uint64
	truncated uint64
	limiter   *rate.Limiter
	buf       []byte
	overflow  bool
	now       func() time.Time
}

// NewStderrRing creates a new bounded stderr ring buffer.
func NewStderrRing() *StderrRing {
	return &StderrRing{
		limiter: rate.NewLimiter(rate.Limit(stderrRate), stderrBurst),
		now:     func() time.Time { return time.Now().UTC() },
	}
}

// Write implements io.Writer, splitting lines, truncating >4KB lines, and
// applying token-bucket rate limiting.
func (r *StderrRing) Write(p []byte) (int, error) {
	n := len(p)
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(p) > 0 {
		part, rest, complete := bytes.Cut(p, []byte{'\n'})
		// Retain one extra byte so a trailing carriage return does not count
		// toward the truncation limit.
		keep := min(len(part), stderrMaxLine+1-len(r.buf))
		r.buf = append(r.buf, part[:keep]...)
		r.overflow = r.overflow || keep < len(part)
		if complete {
			r.flushLocked()
		}
		p = rest
	}
	return n, nil
}

// Flush flushes any trailing partial line.
func (r *StderrRing) Flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.flushLocked()
}

func (r *StderrRing) flushLocked() {
	line := r.buf
	if !r.overflow {
		line = bytes.TrimSuffix(line, []byte{'\r'})
	}
	if len(line) > 0 {
		r.pushLineLocked(line[:min(len(line), stderrMaxLine)], r.overflow || len(line) > stderrMaxLine)
	}
	r.buf = r.buf[:0]
	r.overflow = false
}

func (r *StderrRing) pushLineLocked(line []byte, trunc bool) {
	if trunc {
		r.truncated++
	}
	now := r.now()
	if !r.limiter.AllowN(now, 1) {
		r.dropped++
		return
	}
	r.seq++
	entry := broker.RunnerLogLine{
		Seq:  r.seq,
		Time: now,
		Line: string(line),
	}
	if r.count < stderrRingLines {
		r.lines[(r.head+r.count)%stderrRingLines] = entry
		r.count++
	} else {
		r.lines[r.head] = entry
		r.head = (r.head + 1) % stderrRingLines
	}
}

// Snapshot returns all buffered lines with Seq > sinceSeq.
func (r *StderrRing) Snapshot(sinceSeq uint64) broker.RunnerLogs {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]broker.RunnerLogLine, 0, r.count)
	for i := range r.count {
		entry := r.lines[(r.head+i)%stderrRingLines]
		if entry.Seq > sinceSeq {
			out = append(out, entry)
		}
	}
	return broker.RunnerLogs{
		Lines:     out,
		Dropped:   r.dropped,
		Truncated: r.truncated,
	}
}

// rpcEnvelope is a minimal JSON-RPC 2.0 frame preserving raw result/error/id.
type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

// StdioBridge multiplexes MCP Streamable HTTP requests over a single stdio
// JSON-RPC stream while preserving raw result bytes for fingerprint stability.
type StdioBridge struct {
	stdin   io.WriteCloser
	stdout  io.ReadCloser
	writeMu sync.Mutex

	nextID  atomic.Int64
	pendMu  sync.Mutex
	pending map[string]chan rpcEnvelope

	initMu     sync.Mutex
	initDone   bool
	modern     bool
	initResult json.RawMessage
	initError  json.RawMessage

	notifyMu  sync.Mutex
	listeners map[uint64]bridgeListener
	nextList  atomic.Uint64

	Stderr   *StderrRing
	ready    atomic.Bool
	closed   atomic.Bool
	done     chan struct{}
	closeMu  sync.RWMutex
	inFlight sync.WaitGroup
}

// NewStdioBridge attaches to an open stdio stream and starts reading responses.
func NewStdioBridge(stdin io.WriteCloser, stdout io.ReadCloser, stderr *StderrRing) *StdioBridge {
	if stderr == nil {
		stderr = NewStderrRing()
	}
	b := &StdioBridge{
		stdin:     stdin,
		stdout:    stdout,
		pending:   make(map[string]chan rpcEnvelope),
		listeners: make(map[uint64]bridgeListener),
		Stderr:    stderr,
		done:      make(chan struct{}),
	}
	go b.readLoop()
	return b
}

// Ready reports whether protocol discovery or initialization has completed.
func (b *StdioBridge) Ready() bool { return b.ready.Load() && !b.closed.Load() }

// Done returns a channel closed when the stdout stream terminates.
func (b *StdioBridge) Done() <-chan struct{} { return b.done }

// Close closes the bridge and rejects pending requests.
func (b *StdioBridge) Close() error {
	b.closeMu.Lock()
	if b.closed.Swap(true) {
		b.closeMu.Unlock()
		return nil
	}
	b.closeMu.Unlock()
	_ = b.stdin.Close()
	_ = b.stdout.Close()
	b.failAllPending(errors.New("stdio bridge closed"))
	<-b.done
	b.inFlight.Wait()
	return nil
}

func (b *StdioBridge) readLoop() {
	defer close(b.done)
	exitErr := errors.New("stdio stream closed")
	defer func() { b.failAllPending(exitErr) }()

	scanner := bufio.NewScanner(b.stdout)
	scanner.Buffer(make([]byte, 64*1024), 16<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var msg rpcEnvelope
		if err := json.Unmarshal(line, &msg); err != nil {
			continue
		}
		if len(msg.ID) == 0 || string(msg.ID) == "null" {
			// Server-initiated notification:
			// - notifications/progress goes to active POST call streams (not GET standalone SSE)
			//   to avoid duplicate delivery;
			// - other notifications (e.g. tools/list_changed) go to GET streams if any,
			//   otherwise to POST streams.
			rawCopy := append([]byte(nil), line...)
			isProgress := msg.Method == "notifications/progress"
			var progressTok string
			if isProgress {
				progressTok = extractProgressToken(msg.Params, false)
			}
			b.notifyMu.Lock()
			if subscriptionID := mcpSubscriptionID(msg.Params); subscriptionID != "" {
				for _, listener := range b.listeners {
					if listener.subscriptionID == subscriptionID {
						select {
						case listener.ch <- rawCopy:
						default:
						}
						break
					}
				}
				b.notifyMu.Unlock()
				continue
			}
			hasGet := false
			for _, l := range b.listeners {
				if l.standalone {
					hasGet = true
					break
				}
			}
			for _, l := range b.listeners {
				if l.subscriptionID != "" {
					continue
				}
				if isProgress {
					if l.standalone {
						continue
					}
					if progressTok == "" || l.progressToken != progressTok {
						continue
					}
				} else if hasGet && !l.standalone {
					continue
				}
				select {
				case l.ch <- rawCopy:
				default:
				}
			}
			b.notifyMu.Unlock()
			continue
		}
		key := canonicalIDKey(msg.ID)
		b.pendMu.Lock()
		ch, ok := b.pending[key]
		if ok {
			delete(b.pending, key)
		}
		b.pendMu.Unlock()
		if ok {
			ch <- msg
		}
	}
	if err := scanner.Err(); err != nil {
		exitErr = fmt.Errorf("stdio stream closed: %w", err)
	}
}

func (b *StdioBridge) failAllPending(err error) {
	b.pendMu.Lock()
	defer b.pendMu.Unlock()
	errJSON, _ := json.Marshal(map[string]any{
		"code":    -32000,
		"message": err.Error(),
	})
	for k, ch := range b.pending {
		delete(b.pending, k)
		ch <- rpcEnvelope{JSONRPC: "2.0", Error: errJSON}
	}
}

func canonicalIDKey(raw json.RawMessage) string {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(bytes.TrimSpace(raw))
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func (b *StdioBridge) writeLine(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	if b.closed.Load() {
		return errors.New("stdio bridge closed")
	}
	_, err = b.stdin.Write(data)
	return err
}

type bridgeListener struct {
	standalone     bool
	progressToken  string
	subscriptionID string
	ch             chan []byte
}

func (b *StdioBridge) addStandaloneListener() (uint64, chan []byte) {
	id := b.nextList.Add(1)
	ch := make(chan []byte, 32)
	b.notifyMu.Lock()
	b.listeners[id] = bridgeListener{standalone: true, ch: ch}
	b.notifyMu.Unlock()
	return id, ch
}

func extractProgressToken(params json.RawMessage, fromMeta bool) string {
	if len(params) == 0 {
		return ""
	}
	if fromMeta {
		var p struct {
			Meta struct {
				ProgressToken json.RawMessage `json:"progressToken"`
			} `json:"_meta"`
		}
		if json.Unmarshal(params, &p) == nil && len(p.Meta.ProgressToken) > 0 {
			return canonicalIDKey(p.Meta.ProgressToken)
		}
		return ""
	}
	var p struct {
		ProgressToken json.RawMessage `json:"progressToken"`
	}
	if json.Unmarshal(params, &p) == nil && len(p.ProgressToken) > 0 {
		return canonicalIDKey(p.ProgressToken)
	}
	return ""
}

func (b *StdioBridge) removeListener(id uint64) {
	b.notifyMu.Lock()
	delete(b.listeners, id)
	b.notifyMu.Unlock()
}

func (b *StdioBridge) roundTrip(ctx context.Context, method string, params json.RawMessage, onNotify func([]byte)) (rpcEnvelope, error) {
	return b.exchange(ctx, method, params, nil, onNotify)
}

func (b *StdioBridge) exchange(ctx context.Context, method string, params, modernRequestID json.RawMessage, onNotify func([]byte)) (rpcEnvelope, error) {
	idNum := b.nextID.Add(1)
	idRaw, _ := json.Marshal(idNum)
	key := canonicalIDKey(idRaw)
	ch := make(chan rpcEnvelope, 1)

	var lid uint64
	var lch chan []byte
	if onNotify != nil {
		originalProgressToken := mcpMetaValue(params, "progressToken")
		token := extractProgressToken(params, true)
		var subscriptionID string
		if modernRequestID != nil && method == "subscriptions/listen" {
			subscriptionID = key
		}
		if modernRequestID != nil && token != "" {
			params = rewriteMCPMeta(params, "progressToken", idRaw)
			token = key
		}
		lid = b.nextList.Add(1)
		lch = make(chan []byte, 32)
		b.notifyMu.Lock()
		b.listeners[lid] = bridgeListener{ch: lch, progressToken: token, subscriptionID: subscriptionID}
		b.notifyMu.Unlock()
		defer b.removeListener(lid)
		if modernRequestID != nil {
			send := onNotify
			onNotify = func(raw []byte) {
				var notification rpcEnvelope
				if json.Unmarshal(raw, &notification) != nil {
					return
				}
				switch {
				case subscriptionID != "":
					notification.Params = rewriteMCPMeta(notification.Params, mcpSubscriptionKey, modernRequestID)
				case token != "" && notification.Method == "notifications/progress":
					var fields map[string]json.RawMessage
					if json.Unmarshal(notification.Params, &fields) != nil {
						return
					}
					fields["progressToken"] = originalProgressToken
					notification.Params, _ = json.Marshal(fields)
				default:
					return
				}
				encoded, _ := json.Marshal(notification)
				send(encoded)
			}
		}
	}

	b.pendMu.Lock()
	if b.closed.Load() {
		b.pendMu.Unlock()
		return rpcEnvelope{}, errors.New("stdio bridge closed")
	}
	b.pending[key] = ch
	b.pendMu.Unlock()

	req := rpcEnvelope{
		JSONRPC: "2.0",
		ID:      idRaw,
		Method:  method,
		Params:  params,
	}
	if err := b.writeLine(req); err != nil {
		b.pendMu.Lock()
		delete(b.pending, key)
		b.pendMu.Unlock()
		return rpcEnvelope{}, err
	}

	for {
		select {
		case <-ctx.Done():
			b.pendMu.Lock()
			_, pending := b.pending[key]
			delete(b.pending, key)
			b.pendMu.Unlock()
			if modernRequestID != nil && pending {
				cancellation, _ := json.Marshal(map[string]json.RawMessage{"requestId": idRaw})
				_ = b.writeLine(rpcEnvelope{JSONRPC: "2.0", Method: "notifications/cancelled", Params: cancellation})
			}
			return rpcEnvelope{}, ctx.Err()
		case note := <-lch:
			if onNotify != nil {
				onNotify(note)
			}
		case resp := <-ch:
			// Drain any buffered notifications before returning the response.
			for len(lch) > 0 {
				if note := <-lch; onNotify != nil {
					onNotify(note)
				}
			}
			return resp, nil
		}
	}
}

func (b *StdioBridge) ensureInitialized(ctx context.Context, params json.RawMessage) (json.RawMessage, json.RawMessage, error) {
	b.initMu.Lock()
	defer b.initMu.Unlock()
	if b.modern {
		return nil, nil, errors.New("container negotiated stateless MCP")
	}
	if b.initDone {
		return b.initResult, b.initError, nil
	}
	if len(params) == 0 {
		params = json.RawMessage(`{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"airlock-bridge","version":"0.2.0"}}`)
	}
	ictx, cancel := context.WithTimeout(ctx, initTimeout)
	defer cancel()
	resp, err := b.roundTrip(ictx, "initialize", params, nil)
	if err != nil {
		return nil, nil, err
	}
	if len(resp.Error) == 0 {
		_ = b.writeLine(rpcEnvelope{
			JSONRPC: "2.0",
			Method:  "notifications/initialized",
		})
		b.initDone = true
		b.initResult = resp.Result
		b.ready.Store(true)
	} else {
		b.initError = resp.Error
	}
	return resp.Result, resp.Error, nil
}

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
	if version := r.Header.Get("Mcp-Protocol-Version"); version >= modernMCPVersion {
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
		if !strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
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
		w.Header().Set("Content-Type", "text/event-stream")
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

	// Notification (no ID). Hold the negotiation lock so a legacy
	// notification cannot slip onto a newly established modern connection.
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
		if r.Header.Get("Mcp-Session-Id") == "" {
			w.Header().Set("Mcp-Session-Id", randomHex(16))
		} else {
			w.Header().Set("Mcp-Session-Id", r.Header.Get("Mcp-Session-Id"))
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

	wantsSSE := strings.Contains(r.Header.Get("Accept"), "text/event-stream") && req.Method == "tools/call"
	if wantsSSE {
		flusher, ok := w.(http.Flusher)
		if ok {
			var headerSent bool
			resp, err := b.roundTrip(r.Context(), req.Method, req.Params, func(note []byte) {
				if !headerSent {
					w.Header().Set("Content-Type", "text/event-stream")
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
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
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
			if token != "" && !bearerMatch(r.Header.Get("Authorization"), token) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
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
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	case waitErr := <-childDone:
		if waitErr != nil {
			runErr = fmt.Errorf("child process exited: %w", waitErr)
		}
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	_ = bridge.Close()
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	return runErr
}

func bearerMatch(header, expected string) bool {
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	got := header[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}
