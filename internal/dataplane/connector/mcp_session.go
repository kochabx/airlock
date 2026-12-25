package connector

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/protocol"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Session lifecycle: lazy connect, backoff between restarts, and teardown
// of a session whose transport broke.

// connect returns the live session, dialing one when there is none. The
// backoff wait and the dial run outside s.mu, one dial at a time, so a slow
// or restarting downstream never blocks readiness probes or callers that
// only need to see the session is gone; each caller waits on its own ctx.
func (s *MCP) connect(ctx context.Context) (*mcp.ClientSession, error) {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil, errors.New("backend stopped")
	}
	if session := s.session; session != nil {
		s.mu.Unlock()
		return session, nil
	}
	s.mu.Unlock()
	ch := s.dials.DoChan("dial", func() (any, error) {
		return s.dial(context.WithoutCancel(ctx))
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*mcp.ClientSession), nil
	}
}

// dialTimeout bounds one connection attempt, including a stdio start.
const dialTimeout = 30 * time.Second

// dial waits out the restart backoff and opens a new session.
func (s *MCP) dial(ctx context.Context) (*mcp.ClientSession, error) {
	s.mu.Lock()
	if s.session != nil || s.stopped {
		session, stopped := s.session, s.stopped
		s.mu.Unlock()
		if stopped {
			return nil, errors.New("backend stopped")
		}
		return session, nil
	}
	wait := time.Until(s.nextStart)
	var stopCh <-chan struct{}
	if s.scanCtx != nil {
		stopCh = s.scanCtx.Done()
	}
	s.mu.Unlock()
	if wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-stopCh:
			timer.Stop()
			return nil, errors.New("backend stopped")
		case <-timer.C:
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	tr, err := s.transport(dialCtx)
	if err != nil {
		s.mu.Lock()
		s.recordFailureLocked(err)
		s.mu.Unlock()
		return nil, err
	}
	// A tools/list_changed notification invalidates the last pin check at once.
	client := mcp.NewClient(&mcp.Implementation{Name: "airlock", Version: "0.2.0"}, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, req *mcp.ProgressNotificationClientRequest) {
			if relay, ok := s.progress.Load(fmt.Sprint(req.Params.ProgressToken)); ok {
				relay.(*progressRelay).send(protocol.Progress{
					Progress: req.Params.Progress,
					Total:    req.Params.Total,
					Message:  req.Params.Message,
				})
			}
		},
		ToolListChangedHandler: s.toolsChanged,
	})
	var httpClient *http.Client
	if remote, ok := tr.(*mcp.StreamableClientTransport); ok {
		httpClient = remote.HTTPClient
	}
	session, err := client.Connect(dialCtx, tr, nil)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if httpClient != nil {
			httpClient.CloseIdleConnections()
		}
		s.recordFailureLocked(err)
		return nil, err
	}
	if s.stopped {
		_ = session.Close()
		return nil, errors.New("backend stopped")
	}
	s.session, s.httpClient = session, httpClient
	s.failures = 0
	s.nextStart = time.Time{}
	s.setPhase("ready", 100, "")
	if s.connected {
		// A rebuilt session usually means the server restarted, perhaps
		// upgraded: check its tools at once.
		s.verified.Store(0)
		s.Rescan()
	}
	s.connected = true
	if s.Discover != nil {
		go func() {
			_ = session.Wait()
			s.invalidate(session, errors.New("session closed"))
		}()
	}
	return session, nil
}

// Rescan coalesces notifications, including those arriving during a scan.
func (s *MCP) Rescan() {
	s.workerOnce.Do(func() { go s.scanLoop() })
	select {
	case s.dirty <- struct{}{}:
	default:
	}
}

func (s *MCP) toolsChanged(context.Context, *mcp.ToolListChangedRequest) {
	s.verified.Store(0)
	s.Rescan()
}

func (s *MCP) scanLoop() {
	for {
		select {
		case <-s.scanCtx.Done():
			return
		case <-s.dirty:
		}
		for delay := backoffBase; s.scanCtx.Err() == nil; delay = min(2*delay, 30*time.Second) {
			ctx, cancel := context.WithTimeout(s.scanCtx, controlTimeout)
			err := s.scan(ctx)
			cancel()
			if err == nil {
				break
			}
			if s.Logger != nil {
				s.Logger.Warn("tool scan failed; retrying", "upstream", s.Name, "error", err)
			}
			select {
			case <-s.scanCtx.Done():
				return
			case <-s.dirty:
			case <-time.After(delay):
			}
		}
	}
}

func (s *MCP) scan(ctx context.Context) error {
	read := func() ([]broker.Descriptor, error) {
		session, err := s.connect(ctx)
		if err != nil {
			return nil, err
		}
		_, tools, err := s.readTools(ctx, session, s.Discover != nil)
		return tools, err
	}
	if s.Discover != nil {
		return s.Discover(ctx, read)
	}
	_, err := read()
	return err
}

func (s *MCP) delay() {
	s.failures = min(s.failures+1, 6)
	wait := backoffBase << (s.failures - 1)
	if s.Settings.Transport == broker.TransportStdio {
		wait = min(time.Second<<(s.failures-1), 60*time.Second)
	}
	s.nextStart = time.Now().Add(wait)
}

func (s *MCP) recordFailureLocked(err error) {
	s.delay()
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.state.Phase = "backoff"
	s.state.ConsecutiveFailures = s.failures
	s.state.NextRetryAt = s.nextStart
	if err != nil {
		s.state.LastError = err.Error()
	}
}

func (s *MCP) setPhase(phase string, progress int, errMsg string) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.state.Phase = phase
	s.state.PullProgress = progress
	if errMsg != "" {
		s.state.LastError = errMsg
	} else if phase == "ready" {
		s.state.LastError = ""
		s.state.ConsecutiveFailures = 0
		s.state.NextRetryAt = time.Time{}
	}
}

// RuntimeState returns the current container/connection lifecycle state.
func (s *MCP) RuntimeState() controlplane.UpstreamRuntimeState {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.state
}

func (s *MCP) Stop() error {
	if s.stopScan != nil {
		s.stopScan()
	}
	if s.remote() {
		s.closeOpenAPIIdle()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true

	defer s.closeIdle()
	var err error
	if s.session != nil {
		err = s.session.Close()
		s.session = nil
	}
	return err
}

func (s *MCP) Health(ctx context.Context) error {
	if err := s.backoffError(ctx); err != nil {
		return err
	}
	session, err := s.connect(ctx)
	if err != nil {
		return err
	}
	if session.InitializeResult().ProtocolVersion >= "2026-07-28" {
		// Modern MCP uses discovery as its request/response health probe.
		_, err = session.Discover(ctx, nil)
	} else {
		err = session.Ping(ctx, nil)
	}
	if err != nil && s.broken(err) {
		s.invalidate(session, err)
	}
	return err
}

// backoffError returns the last dial error immediately when no session is open
// and the reconnect backoff extends past ctx's deadline, so short status probes
// surface the actual cause instead of timing out on the backoff timer.
func (s *MCP) backoffError(ctx context.Context) error {
	s.mu.Lock()
	stopped := s.stopped
	hasSession := s.session != nil
	nextStart := s.nextStart
	s.mu.Unlock()
	if stopped {
		return errors.New("backend stopped")
	}
	if hasSession || !time.Now().Before(nextStart) {
		return nil
	}
	if deadline, ok := ctx.Deadline(); ok && nextStart.After(deadline) {
		if last := s.RuntimeState().LastError; last != "" {
			return errors.New(last)
		}
		return fmt.Errorf("reconnecting in %s", time.Until(nextStart).Round(time.Second))
	}
	return nil
}

// broken reports whether an error means the shared session is unusable. A
// JSON-RPC error is the downstream answering, and a timed-out HTTP request
// affects only that request; neither may tear down other callers' session.
func (s *MCP) broken(err error) bool {
	var answered *jsonrpc.Error
	switch {
	case errors.As(err, &answered), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return false
	}
	return true
}

// jsonRPCTransportRejected is the SDK's code for a request the transport
// refused, such as an HTTP 5xx from the downstream.
const jsonRPCTransportRejected = -32005

// transportRejected reports a server-side failure (HTTP 5xx and similar).
// It counts against the circuit breaker but does not mean the session is
// gone, so it does not tear the session down.
func transportRejected(err error) bool {
	var answered *jsonrpc.Error
	return errors.As(err, &answered) && answered.Code == jsonRPCTransportRejected
}

func (s *MCP) invalidate(session *mcp.ClientSession, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.session != session {
		return
	}
	_ = session.Close()
	s.recordFailureLocked(err)
	s.session = nil
	s.closeIdle()
	if !s.stopped && s.Discover != nil {
		s.Rescan()
	}
}
