// Package runner implements the decoupled MCP container execution plane
// (airlock runner and airlock stdio-bridge) for Docker/Podman and Kubernetes.
package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const (
	bridgeCallMax = 4 << 20 // 4 MiB max single JSON-RPC request
	initTimeout   = 30 * time.Second
)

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
			b.relayNotification(msg, line)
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

func (b *StdioBridge) relayNotification(msg rpcEnvelope, line []byte) {
	rawCopy := append([]byte(nil), line...)
	isProgress := msg.Method == "notifications/progress"
	var progressTok string
	if isProgress {
		progressTok = extractProgressToken(msg.Params, false)
	}
	b.notifyMu.Lock()
	defer b.notifyMu.Unlock()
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
		return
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

func (b *StdioBridge) exchange(ctx context.Context, method string, params, modernRequestID json.RawMessage,
	onNotify func([]byte)) (rpcEnvelope, error) {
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
		b.initError = nil
		b.ready.Store(true)
	} else {
		b.initError = resp.Error
	}
	return resp.Result, resp.Error, nil
}
