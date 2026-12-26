package connector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/protocol"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sync/singleflight"
)

// Downstream is a long-lived MCP connection the gateway starts, probes and stops.
type Downstream interface {
	Start(context.Context) error
	Stop() error
	Health(context.Context) error
	ListTools(context.Context) (map[string]bool, error)
	SchemaHashes(context.Context) (map[string]string, error)
	broker.Connector
	broker.Executable
}

var _ Downstream = (*MCP)(nil)

type MCP struct {
	httpClient        *http.Client
	slots             chan struct{}
	Settings          Upstream
	ResolveCredential func(context.Context, string) (string, error)
	// SchemaPins are the expected descriptor fingerprints set before Start;
	// SetPins replaces them while the connector is running.
	SchemaPins map[string]string
	pins       atomic.Pointer[map[string]string]
	// pinGeneration counts SetPins calls, so a check that read the
	// downstream under old pins does not act on them.
	pinGeneration atomic.Uint64
	paused        sync.Map
	// progress maps the token sent downstream to the call's sanitized
	// progress callback.
	progress    sync.Map
	progressSeq atomic.Uint64
	verified    atomic.Int64 // unix nanos of the last successful pin check
	checks      singleflight.Group
	dials       singleflight.Group // one connection attempt at a time
	mu          sync.Mutex
	session     *mcp.ClientSession
	stopped     bool
	nextStart   time.Time
	failures    int
	stateMu     sync.RWMutex
	state       controlplane.UpstreamRuntimeState
	workerOnce  sync.Once
	dirty       chan struct{}
	scanCtx     context.Context
	stopScan    context.CancelFunc
	breaker     *broker.Breaker
	// OnDrift is called once for each tool that a pin check newly pauses,
	// so operators get an alert even when no call hits the tool.
	OnDrift func(tool, expected, actual string)
	// Discover reserves a database sequence before calling read for the whole snapshot.
	Discover  func(ctx context.Context, read func() ([]broker.Descriptor, error)) error
	connected bool
	// Name and Drift share drift with other replicas: a drift seen here is
	// reported, and a reported drift pauses every tool of this server.
	Name  string
	Drift broker.DriftStore
	// upstreamPaused stops every tool call until pins are replaced.
	upstreamPaused atomic.Bool
	Logger         *slog.Logger
	// transport openapi: the in-process server and per-call credentials.
	openapiMu sync.Mutex
	// openapiClient is openapiSrv's HTTP client once built, for Stop.
	openapiClient atomic.Pointer[http.Client]
	openapiSrv    *openapiServer
	leases        leaseTable
}

const (
	defaultMaxConcurrency   = 32
	defaultSchemaCheck      = 30 * time.Second
	defaultMaxResponseBytes = 16 << 20
	// controlTimeout bounds gateway-initiated requests to a downstream
	// (closing a session, schema checks) that no caller is waiting on.
	controlTimeout = 15 * time.Second
	// backoffBase is the first retry or reconnect delay; it doubles each time.
	backoffBase = 100 * time.Millisecond
)

func NewMCP(settings Upstream) *MCP {
	slots := settings.MaxConcurrency
	if slots <= 0 {
		slots = defaultMaxConcurrency
	}
	breaker := broker.NewBreaker(broker.BreakerSettings{})
	if settings.CircuitBreaker != nil {
		breaker = broker.NewBreaker(*settings.CircuitBreaker)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &MCP{
		dirty:    make(chan struct{}, 1),
		scanCtx:  ctx,
		stopScan: cancel,
		Settings: settings,
		slots:    make(chan struct{}, slots),
		breaker:  breaker,
	}
}

// Breaker exposes the backend's circuit breaker (nil when disabled).
func (s *MCP) Breaker() *broker.Breaker { return s.breaker }

// Start establishes the session. Publication triggers the initial discovery.
func (s *MCP) Start(ctx context.Context) error {
	_, err := s.connect(ctx)
	return err
}

// guarded runs fn on a session behind the breaker, a concurrency slot and
// the upstream-wide drift pause: tool calls, resource reads and prompts
// all go through it.
func (s *MCP) guarded(ctx context.Context, fn func(*mcp.ClientSession) error) (err error) {
	// The breaker is checked before a concurrency slot is taken, so a dead
	// downstream fails fast instead of filling every slot.
	ticket, err := s.breaker.Allow()
	if err != nil {
		return err
	}
	queued := false // gave up waiting for a local slot
	defer func() {
		// Only transport failures, timeouts and server errors count; a
		// downstream that answers with an error is healthy, and a caller
		// that gave up, a full local queue or a schema pause says nothing
		// about the downstream.
		outcome := broker.CallHealthy
		switch {
		case err == nil:
		case queued, errors.Is(err, ErrSchemaDrift), errors.Is(ctx.Err(), context.Canceled):
			outcome = broker.CallNeutral
		case s.broken(err), errors.Is(err, context.DeadlineExceeded), transportRejected(err):
			outcome = broker.CallFailed
		}
		s.breaker.Done(ticket, outcome)
	}()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		queued = true
		return ctx.Err()
	}
	session, err := s.connect(ctx)
	if err != nil {
		return err
	}
	if s.upstreamPaused.Load() {
		return ErrSchemaDrift
	}
	if err := fn(session); err != nil {
		return err
	}
	s.mu.Lock()
	if s.session == session {
		s.failures = 0
	}
	s.mu.Unlock()
	return nil
}

// CheckBinding reports whether this server can serve binding.
func (s *MCP) CheckBinding(binding broker.BindingMeta) error {
	if binding.SecretRef != "" && !s.remote() {
		return fmt.Errorf(
			"%s: secretRef needs an HTTP or OpenAPI upstream; stdio servers get credentials only at start",
			binding.Name,
		)
	}
	return nil
}

// rpcFailed drops session when err shows it broken, and returns err.
func (s *MCP) rpcFailed(session *mcp.ClientSession, err error) error {
	if err != nil && s.broken(err) {
		s.invalidate(session, err)
	}
	return err
}

// pauseRejection maps an open breaker or a drift pause to its outcome
// (nil for any other error).
func pauseRejection(err error, what string) *broker.Rejection {
	switch {
	case errors.Is(err, broker.ErrCircuitOpen):
		return &broker.Rejection{
			Outcome: broker.OutcomeCircuitOpen,
			Message: "downstream temporarily unavailable",
			Err:     err,
		}
	case errors.Is(err, ErrSchemaDrift):
		return &broker.Rejection{
			Outcome: broker.OutcomeSchemaPaused,
			Message: "downstream " + what + " paused after schema change",
			Err:     err,
		}
	}
	return nil
}

// downstreamRejection is the outcome of a failed resource read or prompt.
func downstreamRejection(err error, what string) error {
	if rej := pauseRejection(err, what); rej != nil {
		return rej
	}
	return &broker.Rejection{
		Outcome: broker.OutcomeDownstreamError,
		Message: "downstream " + what + " failed",
		Err:     err,
	}
}

// progressRelay forwards one call's progress updates to the caller from its
// own goroutine. The downstream session's receive loop only enqueues, so a
// slow client cannot stall other calls on the same session; when the
// queue is full, updates are dropped (progress is advisory).
type progressRelay struct {
	mu     sync.Mutex
	queue  chan protocol.Progress
	closed bool
}

const progressQueue = 16

func newProgressRelay(report func(protocol.Progress)) *progressRelay {
	r := &progressRelay{queue: make(chan protocol.Progress, progressQueue)}
	go func() {
		for p := range r.queue {
			report(p)
		}
	}()
	return r
}

func (r *progressRelay) send(p protocol.Progress) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	select {
	case r.queue <- p:
		return
	default:
	}
	select {
	case <-r.queue:
	default:
	}
	select {
	case r.queue <- p:
	default:
	}
}

func (r *progressRelay) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed {
		r.closed = true
		close(r.queue)
	}
}
