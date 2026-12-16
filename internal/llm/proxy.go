package llm

import (
	"encoding/json/v2"
	"log/slog"
	"net/http"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"go.opentelemetry.io/otel"
)

var (
	llmMeter             = otel.Meter("airlock/llm")
	llmRequestsTotal, _  = llmMeter.Int64Counter("airlock.llm.requests.total")
	llmTokensTotal, _    = llmMeter.Int64Counter("airlock.llm.tokens.total")
	llmFailoversTotal, _ = llmMeter.Int64Counter("airlock.llm.failovers.total")
)

const (
	maxRequestBytes  = 8 << 20 // 8 MiB
	maxResponseBytes = 8 << 20 // 8 MiB
)

// Proxy is the modular multi-provider LLM routing and streaming DLP proxy.
type Proxy struct {
	cfg       Config
	router    *Router
	Quotas    *QuotaTracker
	Policy    broker.PolicyEngine
	Scrub     protocol.ContentScrubber
	Secrets   protocol.SecretLeaser
	Audit     broker.AuditSink
	History   broker.HistoryStore
	Forensics protocol.ForensicsRecorder
	Logger    *slog.Logger
}

// NewProxy constructs an LLM Proxy from cfg.
func NewProxy(cfg Config, counter broker.Counter) (*Proxy, error) {
	router, err := NewRouter(cfg)
	if err != nil {
		return nil, err
	}
	return &Proxy{
		cfg:    cfg,
		router: router,
		Quotas: NewQuotaTracker(cfg.Quotas, counter),
	}, nil
}

// ServeHTTP handles /v1/models, /v1/chat/completions, /v1/responses, /v1/messages.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	meta, ok := protocol.ExtractRequestMeta(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/models":
		p.handleModels(w, meta.Principal)
	case r.Method == http.MethodPost && isCompletionPath(r.URL.Path):
		p.handleCompletion(w, r, meta.Principal, meta.TraceID)
	default:
		http.NotFound(w, r)
	}
}

func (p *Proxy) handleModels(w http.ResponseWriter, principal broker.Principal) {
	models := p.router.VisibleModels(principal)
	data := make([]map[string]any, 0, len(models))
	for _, m := range models {
		data = append(data, map[string]any{
			"id":       m,
			"object":   "model",
			"owned_by": "airlock",
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": data})
}

func isCompletionPath(path string) bool {
	return path == "/v1/chat/completions" || path == "/v1/responses" || path == "/v1/messages"
}

type targetAttempt struct {
	target   TargetConfig
	provider *providerState
	decision broker.Decision
}

func (p *Proxy) logger() *slog.Logger {
	if p.Logger != nil {
		return p.Logger
	}
	return slog.New(slog.DiscardHandler)
}

// Close releases idle provider connections.
func (p *Proxy) Close() {
	for _, prov := range p.router.providers {
		prov.client.CloseIdleConnections()
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, v)
}

func writeErr(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	})
}
