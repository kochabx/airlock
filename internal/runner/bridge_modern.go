package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker/protocol"
)

const modernMCPVersion = "2026-07-28"
const mcpSubscriptionKey = "io.modelcontextprotocol/subscriptionId"

// Leave time for the SDK's initialize fallback when an older container
// ignores the discovery method instead of replying with MethodNotFound.
const modernProbeTimeout = 2 * time.Second

func mcpMetaValue(params json.RawMessage, key string) json.RawMessage {
	var fields struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	_ = json.Unmarshal(params, &fields)
	return fields.Meta[key]
}

func mcpSubscriptionID(params json.RawMessage) string {
	if id := mcpMetaValue(params, mcpSubscriptionKey); len(id) > 0 {
		return canonicalIDKey(id)
	}
	return ""
}

func rewriteMCPMeta(params json.RawMessage, key string, value json.RawMessage) json.RawMessage {
	var fields map[string]json.RawMessage
	var meta map[string]json.RawMessage
	if json.Unmarshal(params, &fields) != nil || fields == nil ||
		json.Unmarshal(fields["_meta"], &meta) != nil || meta == nil {
		return params
	}
	meta[key] = value
	fields["_meta"], _ = json.Marshal(meta)
	rewritten, _ := json.Marshal(fields)
	return rewritten
}

func (b *StdioBridge) serveModern(w http.ResponseWriter, r *http.Request, version string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if version != modernMCPVersion {
		http.Error(w, "unsupported MCP protocol version", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, bridgeCallMax))
	var req rpcEnvelope
	if err != nil || json.Unmarshal(body, &req) != nil || req.JSONRPC != "2.0" ||
		req.Method == "" || req.Method != r.Header.Get(protocol.HeaderMCPMethod) || req.Method == "initialize" {
		http.Error(w, "invalid stateless MCP request", http.StatusBadRequest)
		return
	}

	if len(req.ID) == 0 || string(req.ID) == "null" {
		// HTTP cancels requests by closing their own response streams. A
		// client-supplied stdio cancellation ID could belong to another call.
		http.Error(w, "stateless bridge requires an MCP request", http.StatusBadRequest)
		return
	}
	var bodyVersion string
	if json.Unmarshal(mcpMetaValue(req.Params, "io.modelcontextprotocol/protocolVersion"), &bodyVersion) != nil || bodyVersion != version {
		http.Error(w, "MCP protocol version missing from request metadata or does not match header", http.StatusBadRequest)
		return
	}

	if req.Method == "server/discover" {
		b.discoverModern(w, r, req)
		return
	}
	// A client can skip discovery. Probe the child before forwarding the
	// first request so a handshake-only container never receives tool calls
	// before it has initialized.
	b.initMu.Lock()
	if !b.modern && !b.initDone {
		params, _ := json.Marshal(map[string]json.RawMessage{"_meta": mcpRequestMeta(req.Params)})
		_, _ = b.probeModern(r.Context(), params, req.ID)
	}
	modern := b.modern
	b.initMu.Unlock()
	if !modern {
		http.Error(w, "container requires an MCP initialize handshake", http.StatusBadRequest)
		return
	}

	listening := req.Method == "subscriptions/listen"
	flusher, canStream := w.(http.Flusher)
	acceptsStream := strings.Contains(r.Header.Get(protocol.HeaderAccept), protocol.MediaTypeEventStream)
	if listening && (!canStream || !acceptsStream) {
		http.Error(w, "subscriptions require text/event-stream", http.StatusNotAcceptable)
		return
	}
	var streaming bool
	startStream := func() {
		w.Header().Set(protocol.HeaderContentType, protocol.MediaTypeEventStream)
		w.Header().Set(protocol.HeaderCacheControl, protocol.CacheNoCache)
		w.Header().Set(protocol.HeaderAccelBuffering, "no")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
		streaming = true
	}
	if listening {
		startStream()
	}
	var notify func([]byte)
	if canStream && acceptsStream && (listening || extractProgressToken(req.Params, true) != "") {
		notify = func(data []byte) {
			if !streaming {
				startStream()
			}
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", data)
			flusher.Flush()
		}
	}
	resp, err := b.exchange(r.Context(), req.Method, req.Params, req.ID, notify)
	if err != nil {
		if !streaming && r.Context().Err() == nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		return
	}
	b.ready.Store(true)
	resp.ID = req.ID
	if streaming {
		data, _ := json.Marshal(resp)
		notify(data)
		return
	}
	writeBridgeResponse(w, resp)
}

func (b *StdioBridge) discoverModern(w http.ResponseWriter, r *http.Request, req rpcEnvelope) {
	b.initMu.Lock()
	defer b.initMu.Unlock()
	if b.initDone {
		http.Error(w, "container requires an MCP initialize handshake", http.StatusBadRequest)
		return
	}
	resp, err := b.probeModern(r.Context(), req.Params, req.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if !b.modern || len(resp.Error) != 0 {
		http.Error(w, "container requires an MCP initialize handshake", http.StatusBadRequest)
		return
	}
	resp.ID = req.ID
	writeBridgeResponse(w, resp)
}

func mcpRequestMeta(params json.RawMessage) json.RawMessage {
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(params, &fields)
	return fields["_meta"]
}

// probeModern runs with initMu held so probing cannot race a legacy handshake.
func (b *StdioBridge) probeModern(ctx context.Context, params, requestID json.RawMessage) (rpcEnvelope, error) {
	timeout := modernProbeTimeout
	if b.modern {
		timeout = initTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := b.exchange(ctx, "server/discover", params, requestID, nil)
	if err != nil {
		return resp, err
	}
	var result struct {
		SupportedVersions []string `json:"supportedVersions"`
	}
	if len(resp.Error) == 0 && json.Unmarshal(resp.Result, &result) == nil &&
		slices.Contains(result.SupportedVersions, modernMCPVersion) {
		b.modern = true
		b.ready.Store(true)
	}
	return resp, nil
}

func writeBridgeResponse(w http.ResponseWriter, resp rpcEnvelope) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
