package a2a

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/netguard"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"go.opentelemetry.io/otel"
)

var a2aTasksTotal, _ = otel.Meter("airlock/a2a").Int64Counter("airlock.a2a.tasks.total")

const (
	defaultMaxHops       = 4
	defaultTimeout       = 30 * time.Second
	maxDownstreamPayload = 4 << 20 // 4 MiB
)

// Config configures the A2A gateway.
type Config struct {
	PublicURL       string
	MaxHops         int
	CardPollSeconds int
	Agents          map[string]AgentConfig
}

// AgentConfig describes one downstream A2A agent.
type AgentConfig struct {
	Endpoint       string
	SecretRef      string
	CAFile         string
	CertFile       string
	KeyFile        string
	Roles          []string
	Access         broker.AccessLevel
	Approval       bool
	Impact         string
	PinnedCardHash string
	Timeout        time.Duration
}

// Gateway is the modular A2A protocol security gateway.
type Gateway struct {
	cfg     Config
	agents  map[string]*agentState
	Policy  broker.PolicyEngine
	Scrub   protocol.ContentScrubber
	Secrets protocol.SecretLeaser
	Audit   broker.AuditSink
	Plans   protocol.PlanCreator
	Drift   broker.DriftStore
	Logger  *slog.Logger
	// Forensics records results when policy demands recordForensics.
	Forensics protocol.ForensicsRecorder

	startOnce sync.Once
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

// NewGateway constructs an A2A Gateway from cfg.
func NewGateway(cfg Config) (*Gateway, error) {
	if cfg.MaxHops <= 0 {
		cfg.MaxHops = defaultMaxHops
	}
	agents := make(map[string]*agentState, len(cfg.Agents))
	for name, ac := range cfg.Agents {
		timeout := ac.Timeout
		if timeout <= 0 {
			timeout = defaultTimeout
		}
		opts := netguard.TransportOptions{ResponseHeaderTimeout: timeout}
		if ac.CAFile != "" || ac.CertFile != "" || ac.KeyFile != "" {
			tlsCfg, err := broker.ClientTLS(ac.CAFile, ac.CertFile, ac.KeyFile)
			if err != nil {
				return nil, fmt.Errorf("a2a agent %q tls: %w", name, err)
			}
			opts.TLS = tlsCfg
		}
		agents[name] = &agentState{
			cfg:     ac,
			timeout: timeout,
			// Streams may run long: headers are bounded by the transport,
			// unary calls by a per-request deadline.
			client:     &http.Client{Transport: netguard.NewTransport(opts), CheckRedirect: netguard.NoRedirect},
			pinnedHash: ac.PinnedCardHash,
		}
	}
	return &Gateway{cfg: cfg, agents: agents}, nil
}

func (g *Gateway) logger() *slog.Logger {
	if g.Logger != nil {
		return g.Logger
	}
	return slog.New(slog.DiscardHandler)
}

// ServeHTTP handles /.well-known/agent-card.json and /a2a.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	meta, ok := protocol.ExtractRequestMeta(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == AgentCardPath:
		w.Header().Set("Cache-Control", "private, no-store")
		publicURL := g.cfg.PublicURL
		if publicURL == "" {
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			publicURL = (&url.URL{Scheme: scheme, Host: r.Host}).String()
		}
		writeJSON(w, http.StatusOK, g.aggregatedCard(meta.Principal, publicURL))
	case r.Method == http.MethodPost && (r.URL.Path == "/a2a" || strings.HasPrefix(r.URL.Path, "/a2a/")):
		g.handleRPC(w, r, meta.Principal, meta.TraceID)
	default:
		http.NotFound(w, r)
	}
}

func (g *Gateway) handleRPC(w http.ResponseWriter, r *http.Request, principal broker.Principal, traceID string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxDownstreamPayload+1))
	if err != nil || len(body) > maxDownstreamPayload {
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "invalid request body", nil)
		return
	}
	var req RPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "parse error", nil)
		return
	}
	if req.JSONRPC != "2.0" || !sameRPCID(req.ID, req.ID) {
		writeRPCError(w, http.StatusBadRequest, req.ID, -32600, "invalid JSON-RPC request", nil)
		return
	}
	if r.Header.Get(HeaderVersion) != ProtocolVersion {
		writeRPCError(w, http.StatusBadRequest, req.ID, -32009, "A2A-Version: 1.0 is required", nil)
		return
	}
	streaming := req.Method == "SendStreamingMessage" || req.Method == "SubscribeToTask"
	approvable := req.Method == "SendMessage" || req.Method == "SendStreamingMessage"
	switch req.Method {
	case "SendMessage", "SendStreamingMessage", "GetTask", "CancelTask", "SubscribeToTask":
	case "ListTasks":
		writeRPCError(w, http.StatusBadRequest, req.ID, -32004, "task listing is unavailable for shared downstream credentials", nil)
		return
	default:
		writeRPCError(w, http.StatusBadRequest, req.ID, -32601, "method not found", nil)
		return
	}
	if err := validateParams(req, approvable); err != nil {
		writeRPCError(w, http.StatusBadRequest, req.ID, -32602, err.Error(), nil)
		return
	}

	target, _ := strings.CutPrefix(r.URL.Path, "/a2a/")
	if r.URL.Path == "/a2a" {
		target = ""
		for name, candidate := range g.agents {
			if !broker.Visible(candidate.bindingMeta(name), principal) {
				continue
			}
			if target != "" {
				writeRPCError(w, http.StatusBadRequest, req.ID, -32602, "select an agent using /a2a/{agent}", nil)
				return
			}
			target = name
		}
	}
	agent, ok := g.agents[target]
	if !ok {
		writeRPCError(w, http.StatusNotFound, req.ID, -32001, "unknown target agent", nil)
		return
	}
	meta := agent.bindingMeta(target)
	if !broker.Visible(meta, principal) {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: broker.DecisionDeny, outcome: broker.OutcomeRejected, reason: "role_denied",
		})
		writeRPCError(w, http.StatusForbidden, req.ID, -32000, "agent not visible to principal", nil)
		return
	}
	if agent.isPaused() {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: broker.DecisionDeny, outcome: broker.OutcomeSchemaPaused, reason: "agent_card_drift_paused",
		})
		writeRPCError(w, http.StatusServiceUnavailable, req.ID, -32000, "target agent paused due to card drift", nil)
		return
	}

	chain, loop := buildDelegationChain(principal, r.Header.Get(HeaderDelegationChain), target)
	r = r.WithContext(protocol.WithDLPFindings(r.Context()))
	decision, scrubOpts, proceed := g.governRequest(w, r, &req, principal, target, traceID, meta, chain, loop, streaming, approvable)
	if !proceed {
		return
	}
	g.forwardDownstream(w, r, &req, agent, principal, target, traceID, chain, decision, scrubOpts, streaming)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, v)
}

func writeRPCError(w http.ResponseWriter, status int, id any, code int, message string, data any) {
	writeJSON(w, status, RPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &RPCError{Code: code, Message: message, Data: data},
	})
}
