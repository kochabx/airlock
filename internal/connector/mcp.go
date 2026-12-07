package connector

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/kochabx/airlock/internal/broker"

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
	httpClient *http.Client
	slots      chan struct{}
	process    *os.Process
	Settings   Upstream
	Secrets    SecretProvider
	PluginEnv  map[string]string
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
	// Logger and Scrub receive a stdio child's stderr: Scrub (injected
	// egress DLP) redacts each line before it is logged or kept.
	Logger *slog.Logger
	Scrub  func(string) string
	stderr atomic.Pointer[StderrLog]
	// transport openapi: the in-process server and per-call credentials.
	openapiOnce sync.Once
	// openapiClient is openapiSrv's HTTP client once built, for Stop.
	openapiClient atomic.Pointer[http.Client]
	openapiSrv    *openapiServer
	openapiErr    error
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
	// terminateGrace lets a stdio server exit after stdin closes before it
	// is killed.
	terminateGrace = 250 * time.Millisecond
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

func (s *MCP) ListTools(ctx context.Context) (map[string]bool, error) {
	session, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			return nil, err
		}
		names[tool.Name] = true
	}
	return names, nil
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

func (s *MCP) Call(ctx context.Context, name string, args map[string]any) (result *mcp.CallToolResult, err error) {
	err = s.guarded(ctx, func(session *mcp.ClientSession) error {
		result, err = s.callTool(ctx, session, name, args)
		return err
	})
	return result, err
}

func (s *MCP) callTool(
	ctx context.Context, session *mcp.ClientSession, name string, args map[string]any,
) (*mcp.CallToolResult, error) {
	if expected := s.currentPins()[name]; expected != "" {
		if _, paused := s.paused.Load(name); paused {
			return nil, ErrSchemaDrift
		}
		if err := s.verify(ctx, session, false); err != nil {
			if s.upstreamPaused.Load() {
				return nil, ErrSchemaDrift
			}
			return nil, err
		}
		if _, paused := s.paused.Load(name); paused {
			return nil, ErrSchemaDrift
		}
	}
	params := &mcp.CallToolParams{Name: name, Arguments: args}
	if report := broker.ProgressFrom(ctx); report != nil {
		// A gateway-chosen token: the caller's token never reaches the
		// downstream, and one server cannot address another call's progress.
		token := fmt.Sprintf("airlock-%d", s.progressSeq.Add(1))
		relay := newProgressRelay(report)
		s.progress.Store(token, relay)
		// The SDK delivers a response before it has run the handlers of
		// notifications that arrived ahead of it, so the token stays valid
		// briefly after the call to relay those last updates.
		defer time.AfterFunc(progressGrace, func() {
			s.progress.Delete(token)
			relay.close()
		})
		params.SetProgressToken(token)
	}
	defer s.withOpenAPILease(ctx, params)()
	result, err := session.CallTool(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("MCP backend call: %w", s.rpcFailed(session, err))
	}
	return result, nil
}

// Invoke serves a read call through the downstream MCP server.
func (s *MCP) Invoke(ctx context.Context, call *broker.Call, lease broker.SecretLease) (*broker.Result, error) {
	if err := s.openAPIReadGuard(call); err != nil {
		return nil, err
	}
	ctx, err := s.withLease(ctx, lease)
	if err != nil {
		return nil, err
	}
	return s.forward(ctx, call)
}

// Execute runs an authorized write plan by calling the downstream MCP tool.
func (s *MCP) Execute(ctx context.Context, call *broker.Call, lease broker.SecretLease) (*broker.Result, error) {
	ctx, err := s.withLease(ctx, lease)
	if err != nil {
		return nil, err
	}
	result, err := s.forward(ctx, call)
	if err == nil {
		result.Outcome = "submitted"
		call.ExecutionID = executionID(result)
	}
	return result, err
}

var _ broker.DryRunner = (*MCP)(nil)

// progressGrace is how long progress for a finished call is still relayed.
const progressGrace = 2 * time.Second

// ErrNoDryRun means the binding declares no way to preview a change.
var ErrNoDryRun = errors.New("this MCP write tool declares no dryRunTool or dryRunArgs")

// DryRun previews a write by calling dryRunTool (or the tool itself) with
// the call's arguments merged with dryRunArgs, for example {"dryRun": "All"}.
func (s *MCP) DryRun(ctx context.Context, call *broker.Call, lease broker.SecretLease) (string, error) {
	b := call.Binding
	if b.DryRunTool == "" && len(b.DryRunArgs) == 0 {
		return "", ErrNoDryRun
	}
	tool := b.DryRunTool
	if tool == "" {
		tool = b.Downstream
	}
	args := maps.Clone(b.DownstreamArgs(call.Args))
	if args == nil {
		args = map[string]any{}
	}
	maps.Copy(args, b.DryRunArgs)
	ctx, err := s.withLease(ctx, lease)
	if err != nil {
		return "", err
	}
	response, err := s.Call(ctx, tool, args)
	if err != nil || response == nil || response.IsError {
		return "", &broker.Rejection{Outcome: broker.OutcomeDownstreamError, Message: "dry run failed", Err: err}
	}
	return resultText(response), nil
}

// StatusVia asks a downstream status tool how an execution ended. It maps
// the reply to "succeeded", "failed" or "running".
func (s *MCP) StatusVia(ctx context.Context, tool, executionID string) (string, error) {
	response, err := s.Call(ctx, tool, map[string]any{"executionId": executionID})
	if err != nil || response == nil || response.IsError {
		return "", fmt.Errorf("status tool %s failed: %w", tool, err)
	}
	state := ""
	if data, ok := response.StructuredContent.(map[string]any); ok {
		state, _ = data["state"].(string)
		if state == "" {
			state, _ = data["status"].(string)
		}
	}
	if state == "" {
		state = resultText(response)
	}
	switch state = strings.ToLower(strings.TrimSpace(state)); {
	case slices.Contains([]string{"succeeded", "success", "successful", "completed", "complete", "done"}, state):
		return "succeeded", nil
	case slices.Contains([]string{"failed", "failure", "error", "canceled", "cancelled"}, state):
		return "failed", nil
	}
	return "running", nil
}

// executionID takes the downstream's own identifier for an execution from
// its structured result, when it reports one.
func executionID(result *broker.Result) string {
	data, ok := result.Data.(map[string]any)
	if !ok {
		return ""
	}
	for _, key := range []string{"executionId", "jobId", "operationId", "id"} {
		switch v := data[key].(type) {
		case string:
			return v
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
	}
	return ""
}

func resultText(response *mcp.CallToolResult) string {
	var parts []string
	if response.StructuredContent != nil {
		if raw, err := json.Marshal(response.StructuredContent); err == nil {
			parts = append(parts, string(raw))
		}
	}
	for _, content := range response.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			parts = append(parts, text.Text)
		}
	}
	return strings.Join(parts, "\n")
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

func (s *MCP) forward(ctx context.Context, call *broker.Call) (*broker.Result, error) {
	switch call.Kind {
	case broker.KindResource:
		return s.readResource(ctx, call)
	case broker.KindPrompt:
		return s.getPrompt(ctx, call)
	}
	response, err := s.Call(ctx, call.Binding.Downstream, call.Binding.DownstreamArgs(call.Args))
	if rej := pauseRejection(err, "tool"); rej != nil {
		return nil, rej
	}
	if err == nil && response != nil && response.IsError {
		// A tool error is meant for the caller to correct its call (wrong
		// source, bad argument); egress decides whether it may be shown.
		return nil, &broker.Rejection{
			Outcome: broker.OutcomeDownstreamError,
			Message: "downstream tool failed",
			Detail:  toolErrorText(response),
		}
	}
	if err != nil || response == nil {
		return nil, &broker.Rejection{
			Outcome: broker.OutcomeDownstreamError,
			Message: "downstream tool failed",
			Err:     err,
		}
	}
	result := &broker.Result{Data: response.StructuredContent}
	for _, content := range response.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			result.Content = append(result.Content, text.Text)
		}
	}
	return result, nil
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

func (s *MCP) readResource(ctx context.Context, call *broker.Call) (*broker.Result, error) {
	uri, _ := call.Args["uri"].(string)
	var response *mcp.ReadResourceResult
	err := s.guarded(ctx, func(session *mcp.ClientSession) (err error) {
		response, err = session.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
		return s.rpcFailed(session, err)
	})
	if err != nil {
		return nil, downstreamRejection(err, "resource")
	}
	result := &broker.Result{}
	for _, content := range response.Contents {
		if content.Text != "" {
			result.Content = append(result.Content, content.Text)
		}
	}
	return result, nil
}

func (s *MCP) getPrompt(ctx context.Context, call *broker.Call) (*broker.Result, error) {
	args := map[string]string{}
	for k, v := range call.Args {
		if text, ok := v.(string); ok {
			args[k] = text
		}
	}
	var response *mcp.GetPromptResult
	err := s.guarded(ctx, func(session *mcp.ClientSession) (err error) {
		response, err = session.GetPrompt(ctx, &mcp.GetPromptParams{Name: call.Binding.Downstream, Arguments: args})
		return s.rpcFailed(session, err)
	})
	if err != nil {
		return nil, downstreamRejection(err, "prompt")
	}
	result := &broker.Result{}
	for _, message := range response.Messages {
		if text, ok := message.Content.(*mcp.TextContent); ok {
			result.Content = append(result.Content, string(message.Role)+": "+text.Text)
		}
	}
	return result, nil
}

// Prompts lists downstream prompts with their arguments.
func (s *MCP) Prompts(ctx context.Context) (map[string]*mcp.Prompt, error) {
	session, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]*mcp.Prompt{}
	for prompt, err := range session.Prompts(ctx, nil) {
		if err != nil {
			return nil, err
		}
		out[prompt.Name] = prompt
	}
	return out, nil
}

// maxToolErrorText bounds the tool error text kept for egress. Egress
// scrubs it and then shortens it further for the caller.
const maxToolErrorText = 16 << 10

// toolErrorText joins the text parts of a tool error result.
func toolErrorText(response *mcp.CallToolResult) string {
	var parts []string
	for _, content := range response.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			parts = append(parts, text.Text)
		}
	}
	text := strings.Join(parts, " ")
	if len(text) > maxToolErrorText {
		// Drop the word the cut falls in, so no partial secret is kept.
		text = text[:max(strings.LastIndexFunc(text[:maxToolErrorText], unicode.IsSpace), 0)]
	}
	return text
}

// progressRelay forwards one call's progress updates to the caller from its
// own goroutine. The downstream session's receive loop only enqueues, so a
// slow client cannot stall other calls on the same session; when the
// queue is full, updates are dropped (progress is advisory).
type progressRelay struct {
	mu     sync.Mutex
	queue  chan broker.Progress
	closed bool
}

const progressQueue = 16

func newProgressRelay(report func(broker.Progress)) *progressRelay {
	r := &progressRelay{queue: make(chan broker.Progress, progressQueue)}
	go func() {
		for p := range r.queue {
			report(p)
		}
	}()
	return r
}

func (r *progressRelay) send(p broker.Progress) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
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
